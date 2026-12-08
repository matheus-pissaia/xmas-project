#[derive(Clone)]
pub struct AppState {
    pub database: database::Pool,
    pub cipher: std::sync::Arc<seal::Cipher>,
    pub indexes: std::sync::Arc<blind_index::Indexes>,
    pub sample_watch: features::watch::Hub<features::samples::Archival>,
}
