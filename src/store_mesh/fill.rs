//! Peer fills use Narjar's publication API. No Nix store handle is available here.
use super::{
    Bytes, H2Response, MeshNarRoute, MeshState, NarProvider, NarRepresentation, Storage, StoreHash,
    WireEncoding, http2_open, listener_addresses, locked, mdns_agent, parse_content_length,
};
use crate::cache::{
    narinfo::TrustedPublicKeys,
    storage::{NarUploadPolicy, StorageError},
};
use std::{
    io::{self, Read},
    sync::Arc,
    time::Duration,
};

pub(crate) struct LocalCache {
    pub(crate) storage: Arc<Storage>,
    pub(crate) fill: Option<PeerFill>,
}

impl LocalCache {
    pub(super) fn narinfo(&self, hash: &StoreHash) -> Result<Option<Vec<u8>>, StorageError> {
        if self.fill.is_some() {
            self.storage
                .read_advertised_narinfo(hash)
                .map(|info| info.map(|v| v.bytes))
        } else {
            self.storage.read_peer_narinfo(hash)
        }
    }
}

pub(crate) struct PeerFill {
    pub(crate) keys: Arc<TrustedPublicKeys>,
    pub(crate) policy: NarUploadPolicy,
    pub(crate) encoding: WireEncoding,
}

impl PeerFill {
    pub(super) fn publish(
        &self,
        state: &MeshState,
        storage: &Storage,
        hash: &StoreHash,
        normalized: &[u8],
        route: &MeshNarRoute,
    ) -> Result<(), String> {
        let metadata = self
            .keys
            .verify_external_narinfo_for_transfer(hash, normalized.to_vec())
            .map_err(|_| "invalid or untrusted peer narinfo")?
            .into_publication();
        let identity = metadata.claims().identity();
        if route.identity != identity || route.representation.identity() != identity {
            return Err("peer identity changed".into());
        }
        let size = route.representation.encoded_size().get();
        self.policy
            .ensure_encoded_size_within_limit(size)
            .map_err(|e| e.to_string())?;
        let _worker = state
            .blocking_peer_io
            .try_acquire()
            .map_err(|_| "peer I/O capacity exhausted")?;
        let _decoder = match route.representation.file_name().encoding() {
            WireEncoding::Raw => None,
            WireEncoding::Compressed(_) => Some(
                state
                    .mdns_decoders
                    .try_acquire()
                    .map_err(|_| "decoder busy")?,
            ),
        };
        tokio::task::block_in_place(|| {
            match storage.verify_read_through_payloads(NarRepresentation::Raw(identity)) {
                Ok(()) => {}
                Err(StorageError::MissingNar) => {
                    let staging = storage
                        .reserve_read_through_staging(
                            identity,
                            size,
                            self.policy.min_free_bytes(),
                            None,
                        )
                        .map_err(|e| e.to_string())?;
                    let reader = open_peer(state, route)?;
                    storage
                        .publish_read_through_nar(
                            route.representation.file_name(),
                            reader,
                            size,
                            self.policy.bounded_by_nar_size(identity),
                            staging,
                        )
                        .map_err(|e| e.to_string())?;
                }
                Err(e) => return Err(e.to_string()),
            }
            storage
                .bind_read_through_narinfo(metadata, self.encoding, self.policy)
                .and_then(|bound| bound.publish_read_through(None))
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }
}

fn open_peer(state: &MeshState, route: &MeshNarRoute) -> Result<Box<dyn Read>, String> {
    let size = route.representation.encoded_size().get();
    match &route.provider {
        NarProvider::Mesh(host) => {
            let deadline = tokio::time::Instant::now() + state.stall;
            let response = tokio::runtime::Handle::current()
                .block_on(http2_open(state, host, &route.upstream_url, deadline))
                .map_err(|e| e.to_string())?;
            if response.status != 200 || response.content_length.is_some_and(|n| n != size) {
                return Err("invalid mesh NAR response".into());
            }
            Ok(Box::new(MeshReader {
                response,
                chunk: Bytes::new(),
                stall: state.stall,
            }))
        }
        NarProvider::Mdns(cache) => {
            let catalog = &state.mdns_catalog;
            if catalog.is_self(
                cache,
                &locked(&catalog.self_names),
                &listener_addresses(catalog.listener),
            ) {
                return Err("refusing a peer fill from this cache".into());
            }
            let response = mdns_agent(cache, catalog.listener, state.stall)
                .get(&route.upstream_url)
                .header("Accept-Encoding", "identity")
                .call()
                .map_err(|_| "mDNS NAR request failed")?;
            if response.status() != 200
                || parse_content_length(response.headers())?.is_some_and(|n| n != size)
                || response
                    .headers()
                    .get_all("content-encoding")
                    .iter()
                    .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
            {
                return Err("invalid mDNS NAR response".into());
            }
            Ok(Box::new(response.into_body().into_reader()))
        }
        NarProvider::Local | NarProvider::External(_) => Err("unsupported peer fill source".into()),
    }
}

/// Bridge HTTP/2 flow control to the blocking, bounded storage decoder.
struct MeshReader {
    response: H2Response,
    chunk: Bytes,
    stall: Duration,
}

impl Read for MeshReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.chunk.is_empty() {
            self.chunk = tokio::runtime::Handle::current().block_on(async {
                tokio::time::timeout(self.stall, async {
                    while let Some(frame) = self.response.body.data().await {
                        let chunk = frame.map_err(io::Error::other)?;
                        if !chunk.is_empty() {
                            return Ok::<_, io::Error>(chunk);
                        }
                    }
                    Ok(Bytes::new())
                })
                .await
                .map_err(|_| io::ErrorKind::TimedOut)?
            })?;
        }
        let n = buf.len().min(self.chunk.len());
        buf[..n].copy_from_slice(&self.chunk.split_to(n));
        self.response
            .flow
            .release_capacity(n)
            .map_err(io::Error::other)?;
        Ok(n)
    }
}
