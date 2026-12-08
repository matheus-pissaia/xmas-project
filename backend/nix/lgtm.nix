{ pkgs }:
let
  ports = {
    otlp = 4318;
    alloy = 12345;
    grafana = 3000;
    loki = 3100;
    lokiGrpc = 9096;
    tempo = 3200;
    tempoGrpc = 9097;
    tempoOtlp = 4418;
    mimir = 9009;
    mimirGrpc = 9098;
  };

  host = "127.0.0.1";
  at = port: "${host}:${toString port}";
  url = port: "http://${at port}";

  datasources = pkgs.writeText "datasources.yaml" (
    builtins.toJSON {
      apiVersion = 1;
      datasources = [
        {
          name = "Mimir";
          type = "prometheus";
          uid = "mimir";
          url = "${url ports.mimir}/prometheus";
          isDefault = true;
        }
        {
          name = "Loki";
          type = "loki";
          uid = "loki";
          url = url ports.loki;
          jsonData.derivedFields = [
            {
              name = "trace_id";
              matcherType = "label";
              matcherRegex = "trace_id";
              datasourceUid = "tempo";
              url = "$\${__value.raw}";
              urlDisplayLabel = "Trace";
            }
          ];
        }
        {
          name = "Tempo";
          type = "tempo";
          uid = "tempo";
          url = url ports.tempo;
          jsonData = {
            tracesToLogsV2 = {
              datasourceUid = "loki";
              filterByTraceID = true;
              spanStartTimeShift = "-5m";
              spanEndTimeShift = "5m";
              tags = [
                {
                  key = "service.name";
                  value = "service_name";
                }
              ];
            };
            lokiSearch.datasourceUid = "loki";
          };
        }
      ];
    }
  );

  alloyConfig = pkgs.writeText "config.alloy" ''
    otelcol.receiver.otlp "default" {
      http {
        endpoint = "${at ports.otlp}"
      }

      output {
        logs    = [otelcol.exporter.otlphttp.loki.input]
        traces  = [otelcol.exporter.otlphttp.tempo.input]
        metrics = [otelcol.exporter.otlphttp.mimir.input]
      }
    }

    otelcol.exporter.otlphttp "loki" {
      client {
        endpoint = "${url ports.loki}/otlp"
      }
    }

    otelcol.exporter.otlphttp "tempo" {
      client {
        endpoint = "${url ports.tempoOtlp}"
      }
    }

    otelcol.exporter.otlphttp "mimir" {
      client {
        endpoint = "${url ports.mimir}/otlp"
      }
    }
  '';
in
pkgs.writeShellApplication {
  name = "lgtm";
  runtimeInputs = [
    pkgs.coreutils
    pkgs.curl
    pkgs.grafana
    pkgs.grafana-alloy
    pkgs.grafana-loki
    pkgs.mimir
    pkgs.tempo
  ];
  text = ''
    dir="$(mktemp -d "''${TMPDIR:-/tmp}/scaffold-lgtm.XXXXXX")"
    pids=()
    stop() {
      if [ "''${#pids[@]}" -gt 0 ]; then
        kill "''${pids[@]}" 2> /dev/null || true
        wait "''${pids[@]}" 2> /dev/null || true
      fi
      rm -rf "$dir"
    }
    trap stop EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    mkdir -p "$dir"/{logs,loki,tempo,mimir,alloy,grafana/data,grafana/provisioning/datasources}

    cat > "$dir/loki.yaml" <<EOF
    auth_enabled: false
    server:
      http_listen_address: ${host}
      http_listen_port: ${toString ports.loki}
      grpc_listen_address: ${host}
      grpc_listen_port: ${toString ports.lokiGrpc}
    common:
      instance_addr: ${host}
      path_prefix: $dir/loki
      storage:
        filesystem:
          chunks_directory: $dir/loki/chunks
          rules_directory: $dir/loki/rules
      replication_factor: 1
      ring:
        kvstore:
          store: inmemory
    ingester:
      lifecycler:
        min_ready_duration: 0s
    schema_config:
      configs:
        - from: 2026-01-01
          store: tsdb
          object_store: filesystem
          schema: v13
          index:
            prefix: index_
            period: 24h
    analytics:
      reporting_enabled: false
    EOF

    cat > "$dir/tempo.yaml" <<EOF
    server:
      http_listen_address: ${host}
      http_listen_port: ${toString ports.tempo}
      grpc_listen_address: ${host}
      grpc_listen_port: ${toString ports.tempoGrpc}
    distributor:
      receivers:
        otlp:
          protocols:
            http:
              endpoint: ${at ports.tempoOtlp}
    storage:
      trace:
        backend: local
        local:
          path: $dir/tempo/traces
        wal:
          path: $dir/tempo/wal
    usage_report:
      reporting_enabled: false
    EOF

    cat > "$dir/mimir.yaml" <<EOF
    multitenancy_enabled: false
    activity_tracker:
      filepath: $dir/mimir/activity.log
    server:
      http_listen_address: ${host}
      http_listen_port: ${toString ports.mimir}
      grpc_listen_address: ${host}
      grpc_listen_port: ${toString ports.mimirGrpc}
    common:
      storage:
        backend: filesystem
        filesystem:
          dir: $dir/mimir/data
    blocks_storage:
      storage_prefix: blocks
      tsdb:
        dir: $dir/mimir/tsdb
      bucket_store:
        sync_dir: $dir/mimir/tsdb-sync
    compactor:
      data_dir: $dir/mimir/compactor
      sharding_ring:
        kvstore:
          store: inmemory
    distributor:
      ring:
        instance_addr: ${host}
        kvstore:
          store: inmemory
    ingester:
      ring:
        instance_addr: ${host}
        kvstore:
          store: inmemory
        replication_factor: 1
    store_gateway:
      sharding_ring:
        replication_factor: 1
    ruler_storage:
      storage_prefix: rules
    usage_stats:
      enabled: false
    EOF

    cat > "$dir/grafana.ini" <<EOF
    [paths]
    data = $dir/grafana/data
    logs = $dir/logs
    plugins = $dir/grafana/plugins
    provisioning = $dir/grafana/provisioning
    [server]
    http_addr = ${host}
    http_port = ${toString ports.grafana}
    [auth]
    disable_login_form = true
    [auth.anonymous]
    enabled = true
    org_role = Admin
    [analytics]
    reporting_enabled = false
    check_for_updates = false
    check_for_plugin_updates = false
    [news]
    news_feed_enabled = false
    EOF
    cp ${datasources} "$dir/grafana/provisioning/datasources/lgtm.yaml"

    start() {
      local name="$1"
      shift
      "$@" > "$dir/logs/$name.log" 2>&1 &
      pids+=("$!")
    }

    ready() {
      local name="$1" url="$2" pid="$3"
      for _ in $(seq 1 1200); do
        if curl --silent --fail --output /dev/null "$url"; then
          return
        fi
        if ! kill -0 "$pid" 2> /dev/null; then
          tail -n 20 "$dir/logs/$name.log" >&2
          echo "dev lgtm: $name stopped before it was ready; its log is above" >&2
          exit 1
        fi
        sleep 0.1
      done
      tail -n 20 "$dir/logs/$name.log" >&2
      echo "dev lgtm: $name wasn't ready in two minutes; its log is above" >&2
      exit 1
    }

    start loki loki -config.file="$dir/loki.yaml"
    loki_pid="$!"
    start tempo tempo -config.file="$dir/tempo.yaml" \
      -live-store.wal.path="$dir/tempo/live-store/traces" \
      -live-store.shutdown_marker_dir="$dir/tempo/live-store/shutdown-marker" \
      -block-builder.wal.path="$dir/tempo/block-builder" \
      -backend-schedulerbackend-scheduler.local-work-path="$dir/tempo/scheduler"
    tempo_pid="$!"
    mimir_addresses=()
    for part in alertmanager.sharding-ring compactor.ring distributor.ring ingester.ring \
      overrides-exporter.ring querier.ring query-frontend query-scheduler.ring ruler.ring \
      store-gateway.sharding-ring; do
      mimir_addresses+=("-$part.instance-addr=${host}")
    done
    start mimir mimir -config.file="$dir/mimir.yaml" "''${mimir_addresses[@]}"
    mimir_pid="$!"
    start alloy alloy run --server.http.listen-addr=${at ports.alloy} \
      --storage.path="$dir/alloy" --disable-reporting ${alloyConfig}
    alloy_pid="$!"
    start grafana grafana server --homepath ${pkgs.grafana}/share/grafana \
      --config "$dir/grafana.ini"
    grafana_pid="$!"

    echo "dev lgtm: starting Loki, Tempo, Mimir, Alloy and Grafana, with their data in $dir" >&2
    ready loki ${url ports.loki}/ready "$loki_pid"
    ready tempo ${url ports.tempo}/ready "$tempo_pid"
    ready mimir ${url ports.mimir}/ready "$mimir_pid"
    ready alloy ${url ports.alloy}/-/ready "$alloy_pid"
    ready grafana ${url ports.grafana}/api/health "$grafana_pid"

    cat <<EOF
    The LGTM stack is up, until ctrl-c. To send it this checkout's telemetry, put this in
    .env.override, and \`dev run\`:

      OTEL_EXPORTER_OTLP_ENDPOINT=${url ports.otlp}

    Grafana: ${url ports.grafana}, with Loki, Tempo and Mimir as its data sources.
    The logs of each are in $dir/logs.
    EOF

    status=0
    wait -n "''${pids[@]}" || status=$?
    echo "dev lgtm: one of them stopped; the logs are in $dir/logs, which goes now" >&2
    (exit "$((status == 0 ? 1 : status))")
  '';
}
