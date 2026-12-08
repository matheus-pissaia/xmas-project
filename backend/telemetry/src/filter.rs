pub struct Filter(tracing_subscriber::EnvFilter);

impl Filter {
    pub(crate) fn into_inner(self) -> tracing_subscriber::EnvFilter {
        self.0
    }
}

impl std::str::FromStr for Filter {
    type Err = FilterError;

    fn from_str(directives: &str) -> Result<Self, Self::Err> {
        let filter = tracing_subscriber::EnvFilter::builder().with_regex(false).parse(directives);
        filter.map(Self).map_err(FilterError)
    }
}

impl std::fmt::Debug for Filter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Filter({})", self.0)
    }
}

#[derive(Debug)]
pub struct FilterError(tracing_subscriber::filter::ParseError);

impl std::fmt::Display for FilterError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, formatter)
    }
}

impl std::error::Error for FilterError {}

#[cfg(test)]
mod tests {
    #[test]
    fn a_filter_is_its_directives_and_each_must_parse() {
        let filter: crate::filter::Filter = "info,h2=warn".parse().unwrap();
        assert_eq!(format!("{filter:?}"), "Filter(h2=warn,info)");
        assert_eq!(filter.into_inner().to_string(), "h2=warn,info");

        let level = "error parsing level filter: expected one of \"off\", \"error\", \"warn\", \
                     \"info\", \"debug\", \"trace\", or a number 0-5";
        for (refused, error) in [("info,h2=loud", level), ("info,[", "invalid filter directive")] {
            let refusal = refused.parse::<crate::filter::Filter>().unwrap_err();
            assert_eq!(refusal.to_string(), error, "{refused}");
        }
    }
}
