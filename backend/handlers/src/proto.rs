#![expect(
    clippy::pedantic,
    clippy::allow_attributes,
    clippy::allow_attributes_without_reason,
    clippy::as_conversions,
    reason = "it is generated, so there is nothing here to change"
)]

tonic::include_proto!("scaffold.v1");

pub const FILE_DESCRIPTOR_SET: &[u8] = tonic::include_file_descriptor_set!("scaffold.v1");

pub mod admin {
    tonic::include_proto!("scaffold.admin.v1");

    pub const FILE_DESCRIPTOR_SET: &[u8] = tonic::include_file_descriptor_set!("scaffold.admin.v1");
}
