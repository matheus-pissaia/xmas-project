use diesel::expression_methods::ExpressionMethods as _;

let _ = database::schema::cron_runs::key.eq("prune-runs");
