//! The Kubernetes CRI v1 API types, clients and servers, generated from
//! the vendored [cri-api v1 proto](https://github.com/kubernetes/cri-api/tree/master/pkg/apis/runtime/v1/api.proto)
//! at the version upstream `critest` v1.37 validates against. The crate
//! is vendored because the released `k8s-cri` pins an older proto that
//! lacks `ImageSpec.image_ref` (KEP-5365) and the other 1.37 fields.
//!
//! ```ignore
//! use k8s_cri::v1::runtime_service_client::RuntimeServiceClient;
//! use k8s_cri::v1::ListContainersRequest;
//!
//! #[tokio::main]
//! async fn main() {
//!     let mut client = RuntimeServiceClient::connect("http://[::1]:50051")
//!         .await
//!         .expect("connect to the runtime");
//!     let request = tonic::Request::new(ListContainersRequest { filter: None });
//!     let response = client.list_containers(request).await.expect("list containers");
//!     println!("{response:?}");
//! }
//! ```

// The generated code is upstream output: its style is not ours to fix.
#![allow(clippy::pedantic, deprecated, missing_docs, unused_qualifications)]

/// The CRI v1 API.
#[allow(clippy::doc_lazy_continuation)]
pub mod v1 {
    tonic::include_proto!("runtime.v1");
}
