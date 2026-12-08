pub(crate) trait Whole: Sized {
    type Whole: Send + 'static;

    fn whole(self) -> Result<Self::Whole, Unset>;
}

pub(crate) struct Unset {
    path: String,
    said: &'static str,
}

impl Unset {
    pub(crate) fn new(path: &str, said: &'static str) -> Self {
        Self { path: path.to_owned(), said }
    }
}

pub(crate) fn required<T>(value: Option<T>, field: &str) -> Result<T, Unset> {
    value.ok_or_else(|| Unset::new(field, "a request sets it"))
}

pub(crate) fn within<T>(whole: Result<T, Unset>, field: &str) -> Result<T, Unset> {
    whole.map_err(|Unset { path, said }| Unset { path: format!("{field}.{path}"), said })
}

pub(crate) fn request<Q: Whole>(
    request: tonic::Request<Q>,
) -> Result<tonic::Request<Q::Whole>, tonic::Status> {
    let (metadata, extensions, message) = request.into_parts();
    let message = message.whole().map_err(|Unset { path, said }| {
        tonic::Status::invalid_argument(format!("{path}: {said}"))
    })?;
    Ok(tonic::Request::from_parts(metadata, extensions, message))
}

struct Adapted<T>(T);

include!(concat!(env!("OUT_DIR"), "/whole.rs"));
