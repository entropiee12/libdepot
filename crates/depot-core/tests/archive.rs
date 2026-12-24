use depot_core::archive::{inspect, Limits};
use std::io::Write;

fn zstd_tar(build: impl Fn(&mut tar::Builder<&mut Vec<u8>>)) -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        build(&mut builder);
        builder.finish().unwrap();
    }
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 0).unwrap();
    encoder.write_all(&tar_bytes).unwrap();
    encoder.finish().unwrap()
}

fn raw_header(name: &[u8], size: u64) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name);
    // mode
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    // typeflag '0'
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    // checksum spaces then computed
    for b in &mut h[148..156] {
        *b = b' ';
    }
    let sum: u32 = h.iter().copied().map(u32::from).sum();
    let chk = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(chk.as_bytes());
    h
}

#[test]
fn rejects_parent_traversal() {
    let mut tar_bytes = Vec::new();
    tar_bytes.extend_from_slice(&raw_header(b"../evil.txt", 1));
    tar_bytes.extend_from_slice(b"x");
    tar_bytes.resize(tar_bytes.len().div_ceil(512) * 512, 0);
    tar_bytes.resize(tar_bytes.len() + 1024, 0);
    let compressed = zstd::stream::encode_all(&tar_bytes[..], 0).unwrap();
    let err = inspect(&compressed[..], Limits::default()).unwrap_err();
    assert!(format!("{err}").contains("unsafe path"), "{err}");
}

#[test]
fn rejects_absolute_path() {
    let mut tar_bytes = Vec::new();
    tar_bytes.extend_from_slice(&raw_header(b"/etc/passwd", 1));
    tar_bytes.extend_from_slice(b"x");
    tar_bytes.resize(tar_bytes.len().div_ceil(512) * 512, 0);
    tar_bytes.resize(tar_bytes.len() + 1024, 0);
    let compressed = zstd::stream::encode_all(&tar_bytes[..], 0).unwrap();
    let err = inspect(&compressed[..], Limits::default()).unwrap_err();
    assert!(format!("{err}").contains("absolute"), "{err}");
}

#[test]
fn accepts_simple_archive() {
    let tar_bytes = zstd_tar(|b| {
        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o644);
        header.set_cksum();
        header.set_path("ok.txt").unwrap();
        header.set_cksum();
        b.append(&header, &b"x"[..]).unwrap();
    });
    let entries = inspect(&tar_bytes[..], Limits::default()).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, "ok.txt");
}

#[test]
fn reads_manifest_bytes() {
    let manifest = b"schema = 1\n[package]\nid = \"org.example.app\"\nname = \"Example\"\nversion = \"1.0.0\"\ndescription = \"d\"\n";
    let tar_bytes = zstd_tar(|b| {
        let mut header = tar::Header::new_gnu();
        header.set_size(manifest.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        header.set_path("depot.toml").unwrap();
        header.set_cksum();
        b.append(&header, &manifest[..]).unwrap();
    });
    let bytes = depot_core::archive::read_manifest_bytes(&tar_bytes[..]).unwrap();
    assert_eq!(bytes, manifest);
}

#[test]
fn missing_manifest_is_an_error() {
    let tar_bytes = zstd_tar(|b| {
        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o644);
        header.set_cksum();
        header.set_path("other.txt").unwrap();
        header.set_cksum();
        b.append(&header, &b"x"[..]).unwrap();
    });
    let err = depot_core::archive::read_manifest_bytes(&tar_bytes[..]).unwrap_err();
    assert!(format!("{err}").contains("missing depot.toml"));
}
