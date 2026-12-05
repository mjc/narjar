use std::{fmt, sync::Arc};

use crate::cache::narinfo::{LogicalClaimsMismatch, MAX_NARINFO_BYTES, TrustedPublicKeys};
use ureq::http::StatusCode;

use super::{
    DestinationClient, DestinationNarinfoPolicy, DestinationNarinfoState, NarInfoMetadata,
    PushError, narinfo_url,
    transfer::{LookupPurpose, get_bounded},
};
use crate::http_url::HttpUrl;

#[derive(Clone)]
pub(super) struct TrustedUpstreams {
    entries: Arc<[ConfiguredUpstream]>,
}

impl TrustedUpstreams {
    pub(super) fn from_configuration(
        urls: &[HttpUrl],
        key_values: &[String],
    ) -> Result<Self, PushError> {
        if urls.is_empty() && key_values.is_empty() {
            return Ok(Self {
                entries: Arc::from([]),
            });
        }
        if urls.is_empty() {
            return Err("--trusted-upstream-key requires --trusted-upstream".into());
        }
        if key_values.is_empty() {
            return Err("--trusted-upstream requires --trusted-upstream-key".into());
        }

        let mut keys_by_url = vec![Vec::new(); urls.len()];
        for value in key_values {
            let (upstream, key) = value
                .split_once('#')
                .ok_or_else(|| "trusted upstream keys must use UPSTREAM#NAME:BASE64".to_owned())?;
            let upstream = upstream
                .parse::<HttpUrl>()
                .map_err(|error| format!("invalid trusted upstream URL in key: {error}"))?;
            let index = urls
                .iter()
                .position(|configured| configured == &upstream)
                .ok_or_else(|| {
                    format!("trusted upstream key is scoped to unconfigured upstream {upstream}")
                })?;
            keys_by_url[index].push(key.to_owned());
        }

        let mut entries = Vec::with_capacity(urls.len());
        for (url, keys) in urls.iter().cloned().zip(keys_by_url) {
            if keys.is_empty() {
                return Err(format!("no trusted upstream key configured for {url}").into());
            }
            let keys = TrustedPublicKeys::parse(&keys.join(" "))
                .map_err(|error| format!("invalid trusted upstream key for {url}: {error}"))?;
            entries.push(ConfiguredUpstream { url, keys });
        }
        Ok(Self {
            entries: Arc::from(entries),
        })
    }
}

struct ConfiguredUpstream {
    url: HttpUrl,
    keys: TrustedPublicKeys,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum PushDisposition {
    DestinationPresent,
    DestinationConflict,
    TrustedUpstreamPresent(HttpUrl),
    UploadRequired,
}

pub(super) struct CacheLookup<'a> {
    destination: &'a DestinationClient,
    destination_narinfo: DestinationNarinfoPolicy,
    upstreams: &'a TrustedUpstreams,
}

impl<'a> CacheLookup<'a> {
    pub(super) fn new(
        destination: &'a DestinationClient,
        destination_narinfo: DestinationNarinfoPolicy,
        upstreams: &'a TrustedUpstreams,
    ) -> Self {
        Self {
            destination,
            destination_narinfo,
            upstreams,
        }
    }

    pub(super) fn classify(&self, info: &NarInfoMetadata) -> Result<PushDisposition, PushError> {
        match self.destination_narinfo {
            DestinationNarinfoPolicy::Refresh => Ok(PushDisposition::UploadRequired),
            DestinationNarinfoPolicy::ReuseExisting => {
                match self.destination.narinfo_state(info)? {
                    DestinationNarinfoState::Present => Ok(PushDisposition::DestinationPresent),
                    DestinationNarinfoState::DifferentStorePath => {
                        Ok(PushDisposition::DestinationConflict)
                    }
                    DestinationNarinfoState::Unusable => Ok(PushDisposition::UploadRequired),
                    DestinationNarinfoState::Missing => Ok(self.classify_upstream(info)),
                }
            }
        }
    }

    fn classify_upstream(&self, info: &NarInfoMetadata) -> PushDisposition {
        let mut missing = 0;
        let mut rejected = 0;
        let matched_upstream = self.upstreams.entries.iter().find_map(|upstream| {
            match self.lookup_upstream(upstream, info) {
                UpstreamLookup::Matched(matched) => Some(matched),
                UpstreamLookup::Rejected(reason) => {
                    rejected += 1;
                    eprintln!(
                        "narjar push: trusted upstream {} rejected for {}: {reason}; checking next source",
                        upstream.url,
                        info.claims().store_path()
                    );
                    None
                }
                UpstreamLookup::Missing => {
                    missing += 1;
                    None
                }
            }
        });
        match matched_upstream {
            Some(upstream) => PushDisposition::TrustedUpstreamPresent(upstream),
            None => {
                if !self.upstreams.entries.is_empty() {
                    if rejected == 0 {
                        eprintln!(
                            "narjar push: all {missing} trusted upstream(s) returned HTTP 404 for {}; uploading instead",
                            info.claims().store_path()
                        );
                    } else {
                        eprintln!(
                            "narjar push: no trusted upstream matched {} ({missing} returned HTTP 404, {rejected} rejected); uploading instead",
                            info.claims().store_path()
                        );
                    }
                }
                PushDisposition::UploadRequired
            }
        }
    }

    fn lookup_upstream(
        &self,
        upstream: &ConfiguredUpstream,
        info: &NarInfoMetadata,
    ) -> UpstreamLookup {
        let url = narinfo_url(&upstream.url, info);
        get_bounded(
            &self.destination.agent,
            &url,
            None,
            MAX_NARINFO_BYTES,
            LookupPurpose::UpstreamProbe,
        )
        .map(|response| match response {
            super::transfer::GetResponse::Found(body) => {
                verify_upstream_narinfo(upstream, info, body)
            }
            super::transfer::GetResponse::Missing => UpstreamLookup::Missing,
            super::transfer::GetResponse::UnexpectedStatus(status) => {
                UpstreamLookup::Rejected(UpstreamRejection::UnexpectedStatus(status))
            }
        })
        .unwrap_or_else(|error| UpstreamLookup::Rejected(UpstreamRejection::LookupFailed(error)))
    }
}

fn verify_upstream_narinfo(
    upstream: &ConfiguredUpstream,
    info: &NarInfoMetadata,
    body: Vec<u8>,
) -> UpstreamLookup {
    let claims = match upstream
        .keys
        .verify_external_narinfo(info.claims().store(), body)
    {
        Ok(verified) => verified,
        Err(error) => {
            return UpstreamLookup::Rejected(UpstreamRejection::InvalidNarInfo(error.to_string()));
        }
    };
    match info.claims().compare_logical_claims(claims.claims()) {
        Ok(()) => UpstreamLookup::Matched(upstream.url.clone()),
        Err(mismatch) => UpstreamLookup::Rejected(UpstreamRejection::ClaimsMismatch(mismatch)),
    }
}

enum UpstreamLookup {
    Missing,
    Rejected(UpstreamRejection),
    Matched(HttpUrl),
}

enum UpstreamRejection {
    LookupFailed(PushError),
    UnexpectedStatus(StatusCode),
    InvalidNarInfo(String),
    ClaimsMismatch(LogicalClaimsMismatch),
}

impl fmt::Display for UpstreamRejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LookupFailed(error) => write!(formatter, "lookup failed: {error}"),
            Self::UnexpectedStatus(status) => write!(formatter, "lookup returned HTTP {status}"),
            Self::InvalidNarInfo(error) => formatter.write_str(error),
            Self::ClaimsMismatch(mismatch) => mismatch.fmt(formatter),
        }
    }
}
