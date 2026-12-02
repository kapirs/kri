//! Compile the vendored NRI API proto.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    prost_build::compile_protos(&["proto/nri.proto"], &["proto/"])?;
    Ok(())
}
