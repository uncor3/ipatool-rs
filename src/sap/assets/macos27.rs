//! Exact framework profile used by Go ipatool's macOS 27 SAP runtime.
use crate::{error::ClientError, sap::hex_digest};
use fs2::FileExt;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
enum AssetError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Client(#[from] ClientError),
}
impl From<AssetError> for ClientError {
    fn from(error: AssetError) -> Self {
        match error {
            AssetError::Client(error) => error,
            AssetError::Io(error) => ClientError::Sap(format!("Apple asset extraction: {error}")),
        }
    }
}

pub const CACHE_DIRECTORY: &str = "apple-assets-macos-27-26A434-arm64-v1";
pub const VERSION: &str = "27.0.1";
pub const BUILD: &str = "26A434";

#[derive(Clone)]
pub struct Bundle {
    pub apple_media_services: Vec<u8>,
    pub commerce: Vec<u8>,
    pub core_fp: Vec<u8>,
    pub core_fp_icxs: Vec<u8>,
}

pub struct AdiBundle {
    pub base: Bundle,
    pub adid: Vec<u8>,
    pub fairplayd: Vec<u8>,
    pub kext: Vec<u8>,
}
const ADI_FILES: &[(&str, usize, &str)] = &[
    (
        "adid",
        9_797_952,
        "1fec225b6917206e3d9b00fe636c04878f82bfd06a87a4b6941711de60efab5b",
    ),
    (
        "fairplayd",
        37_689_264,
        "28b4c7b2a5a0409c5020da55fc3984713a8e2b0eec8557076c8717f7166d003e",
    ),
    (
        "FairPlayIOKit",
        2_132_320,
        "47452960ec010d3a80b02cceec73a65f8a9758850fd0fb7b2fdac7a5d1b81025",
    ),
];
const COMPACT_FILES: &[(&str, usize, &str)] = &[
    (
        "commerce",
        2_735_088,
        "c4b2088dd39aeb353f59cb57597902e8317aec66ae7da0414b03c5f932771343",
    ),
    (
        "CoreFP",
        30_764_976,
        "afbc123e688a822d980d5816cc2b52f69fde669d1dca92cf85627e1cbee587f6",
    ),
    (
        "adid",
        3_047_808,
        "43419a206c28bc93ecb8884256088d18306a0a462350f83adbced8e60a94e390",
    ),
    (
        "fairplayd",
        17_389_744,
        "1e58d37e9602dd0ca5e24b14762063b6c310248b4d3a94272771d815e4ea1784",
    ),
];
fn read_asset(directory: &Path, name: &str) -> Result<Vec<u8>, ClientError> {
    let path = directory.join(name);
    let size = std::fs::metadata(&path)
        .map_err(|_| ClientError::Sap(format!("Apple asset {name} unavailable")))?
        .len();
    if !FILES
        .iter()
        .chain(ADI_FILES)
        .chain(COMPACT_FILES)
        .any(|(n, s, _)| *n == name && *s as u64 == size)
    {
        return Err(ClientError::Sap(format!(
            "Apple asset {name} size mismatch"
        )));
    }
    let data = std::fs::read(path)
        .map_err(|_| ClientError::Sap(format!("Apple asset {name} unreadable")))?;
    validate(name, &data)?;
    Ok(data)
}
pub async fn load_adi() -> Result<AdiBundle, ClientError> {
    load_adi_at(cache_directory()?).await
}
async fn load_adi_at(directory: PathBuf) -> Result<AdiBundle, ClientError> {
    let base_directory = directory.clone();
    let base = tokio::task::spawn_blocking(move || load_at(&base_directory))
        .await
        .map_err(|_| ClientError::Sap("base asset worker failed".into()))?
        .map_err(ClientError::from)?;
    tokio::task::spawn_blocking(move || -> Result<AdiBundle, AssetError> {
        private_directory(&directory)?;
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join(".extract.lock"))?;
        FileExt::lock_exclusive(&lock)?;
        let read_all = || -> Result<Vec<Vec<u8>>, ClientError> {
            ADI_FILES
                .iter()
                .map(|(n, _, _)| read_asset(&directory, n))
                .collect()
        };
        let mut files = if let Ok(files) = read_all() {
            files
        } else {
            let source = super::remote::RemoteFile::open_restore_image()?;
            let (filesystem, _) = super::remote::restore_members(&source)?;
            let client = reqwest::blocking::Client::builder()
                .timeout(std::time::Duration::from_secs(120))
                .build()
                .map_err(ClientError::from)?;
            let image = super::aea::Reader::open(filesystem, 11_274_289_152, &client)?;
            let volume = super::apfs::Volume::open(image, 14_189_330_432)?;
            let mut files = Vec::new();
            for ((name, size, _), path) in ADI_FILES[..2].iter().zip([
                "/System/Library/PrivateFrameworks/CoreADI.framework/Versions/A/adid",
                "/System/Library/PrivateFrameworks/CoreFP.framework/Versions/A/fairplayd",
            ]) {
                let file = volume.open_file(path)?;
                if file.len() != *size as u64 {
                    return Err(ClientError::Sap("ADI image size mismatch".into()).into());
                }
                let mut bytes = vec![0; *size];
                file.read_exact_at(0, &mut bytes)?;
                validate(name, &bytes)?;
                files.push(bytes);
            }
            drop(volume);
            let archive = super::remote::kernel_member(&source)?;
            for ((name, _, _), data) in ADI_FILES[..2].iter().zip(&files) {
                install_asset(&directory, name, data)?;
            }
            let kext = super::dyld::export_kernel(&archive)?;
            validate("FairPlayIOKit", &kext)?;
            files.push(kext);
            for ((name, _, _), data) in ADI_FILES.iter().zip(&files) {
                install_asset(&directory, name, data)?;
            }
            files
        }
        .into_iter();
        Ok(AdiBundle {
            base,
            adid: files.next().unwrap(),
            fairplayd: files.next().unwrap(),
            kext: files.next().unwrap(),
        })
    })
    .await
    .map_err(|_| ClientError::Sap("ADI asset worker failed".into()))?
    .map_err(Into::into)
}
fn install_asset(directory: &Path, name: &str, data: &[u8]) -> Result<(), AssetError> {
    validate(name, data)?;
    let mut random = [0; 8];
    getrandom::fill(&mut random)
        .map_err(|_| ClientError::Sap("asset entropy unavailable".into()))?;
    let path = directory.join(format!(".{name}.{:016x}.tmp", u64::from_le_bytes(random)));
    let result = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&path, directory.join(name))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(path);
    }
    result
}

const FILES: &[(&str, usize, &str)] = &[
    (
        "AppleMediaServices",
        14_813_888,
        "95f4558aa2c0ccd9f96ed479e336b630b46bf4b4e0baabc1c1ac8c7d55e21ab4",
    ),
    (
        "commerce",
        8_092_640,
        "76de40a4a32f691947cb926ce3b128d2fc446f7cac9755f831c406cf5a316ac9",
    ),
    (
        "CoreFP",
        94_842_464,
        "2c30fa2b5f695fd66c0360dce72f54757d03ddb7107549715c12cb359a003b46",
    ),
    (
        "CoreFP.icxs",
        7_365_344,
        "cb8f55330ec567da3e692dab5f5388bed0312dd9093340477c5759078cc2aa7b",
    ),
];

pub fn cache_directory() -> Result<PathBuf, ClientError> {
    dirs::cache_dir()
        .map(|root| root.join("ipatool/sap").join(CACHE_DIRECTORY))
        .ok_or_else(|| ClientError::Sap("cannot locate the macOS 27 asset cache".into()))
}

pub fn load_verified(directory: &Path) -> Result<Bundle, ClientError> {
    let mut contents = Vec::new();
    for &(name, _, _) in FILES {
        let bytes = read_asset(directory, name)?;
        contents.push(bytes);
    }
    let mut contents = contents.into_iter();
    Ok(Bundle {
        apple_media_services: contents.next().unwrap(),
        commerce: contents.next().unwrap(),
        core_fp: contents.next().unwrap(),
        core_fp_icxs: contents.next().unwrap(),
    })
}

/// Resolve the shared Go-compatible cache, extracting missing assets on a worker.
pub async fn load() -> Result<Bundle, ClientError> {
    tokio::task::spawn_blocking(|| load_at(&cache_directory()?))
        .await
        .map_err(|error| ClientError::Sap(format!("Apple asset worker failed: {error}")))?
        .map_err(Into::into)
}

fn load_at(directory: &Path) -> Result<Bundle, AssetError> {
    if let Ok(bundle) = load_verified(directory) {
        return Ok(bundle);
    }
    private_directory(directory)?;
    let lock_path = directory.join(".extract.lock");
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options.open(lock_path)?;
    FileExt::lock_exclusive(&lock)?;
    if let Ok(bundle) = load_verified(directory) {
        return Ok(bundle);
    }
    tracing::info!(
        version = VERSION,
        build = BUILD,
        "extracting pinned Apple frameworks from restore image"
    );
    let bundle = extract()?;
    install(directory, &bundle)?;
    Ok(bundle)
}

fn private_directory(directory: &Path) -> Result<(), AssetError> {
    std::fs::create_dir_all(directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn validate(name: &str, data: &[u8]) -> Result<(), ClientError> {
    let digest = hex_digest(data);
    if !FILES
        .iter()
        .chain(ADI_FILES)
        .chain(COMPACT_FILES)
        .any(|(n, size, hash)| *n == name && *size == data.len() && *hash == digest)
    {
        return Err(ClientError::Sap(format!(
            "Apple asset {name} failed integrity verification"
        )));
    }

    Ok(())
}

fn install(directory: &Path, bundle: &Bundle) -> Result<(), AssetError> {
    let contents = [
        &bundle.apple_media_services,
        &bundle.commerce,
        &bundle.core_fp,
        &bundle.core_fp_icxs,
    ];
    for ((name, _, _), data) in FILES.iter().zip(contents) {
        validate(name, data)?;
    }
    for ((name, _, _), data) in FILES.iter().zip(contents) {
        let mut random = [0; 8];
        getrandom::fill(&mut random)
            .map_err(|_| ClientError::Sap("cannot generate asset temporary filename".into()))?;
        let temporary = directory.join(format!(".{name}.{:016x}.tmp", u64::from_le_bytes(random)));
        let write = || -> Result<(), AssetError> {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&temporary)?;
            file.write_all(data)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&temporary, directory.join(name))?;
            Ok(())
        };
        let result = write();
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result?;
    }
    #[cfg(unix)]
    std::fs::File::open(directory)?.sync_all()?;
    Ok(())
}

fn extract() -> Result<Bundle, AssetError> {
    use super::{aea, apfs, dyld, remote};
    let source = remote::RemoteFile::open_restore_image()?;
    let (filesystem, system_os) = remote::restore_members(&source)?;
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(ClientError::from)?;
    let image = aea::Reader::open(filesystem, 11_274_289_152, &client)?;
    if image.len() != 14_189_330_432 {
        return Err(ClientError::Sap("unexpected macOS filesystem size".into()).into());
    }
    let volume = apfs::Volume::open(image, 14_189_330_432)?;
    let paths = [
        (
            "commerce",
            "/System/Library/PrivateFrameworks/CommerceKit.framework/Versions/A/Resources/commerce",
        ),
        (
            "CoreFP",
            "/System/Library/PrivateFrameworks/CoreFP.framework/Versions/A/CoreFP",
        ),
        (
            "CoreFP.icxs",
            "/System/Library/PrivateFrameworks/CoreFP.framework/Versions/A/Resources/CoreFP.icxs",
        ),
    ];
    let mut files = Vec::new();
    for (name, path) in paths {
        let file = volume.open_file(path)?;
        let expected = FILES.iter().find(|(n, _, _)| *n == name).unwrap().1;
        if file.len() != expected as u64 {
            return Err(ClientError::Sap(format!("extracted {name} has unexpected size")).into());
        }
        let mut bytes = vec![0; expected];
        file.read_exact_at(0, &mut bytes)?;
        validate(name, &bytes)?;
        files.push(bytes);
        tracing::debug!(asset = name, "verified extracted Apple framework");
    }
    drop(volume);
    let image = aea::Reader::open(system_os, 2_415_919_104, &client)?;
    if image.len() != 2_879_389_696 {
        return Err(ClientError::Sap("unexpected SystemOS image size".into()).into());
    }
    let volume = apfs::Volume::open(image, 2_879_389_696)?;
    let cache = dyld::Cache::open(|suffix| {
        volume.open_file(&format!(
            "/System/Library/dyld/dyld_shared_cache_arm64e{suffix}"
        ))
    })?;
    let apple_media_services = cache.export_image("/System/Library/PrivateFrameworks/AppleMediaServices.framework/Versions/A/AppleMediaServices")?;
    validate("AppleMediaServices", &apple_media_services)?;
    let mut files = files.into_iter();
    Ok(Bundle {
        apple_media_services,
        commerce: files.next().unwrap(),
        core_fp: files.next().unwrap(),
        core_fp_icxs: files.next().unwrap(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "fetches pinned public Apple assets; uses a temporary cache and synthetic UUID"]
    async fn live_adi_initialization() {
        let directory = PathBuf::from("/tmp/ipatool-adi-assets");
        private_directory(&directory).unwrap();
        for (name, _, _) in FILES {
            let path = directory.join(name);
            if !path.exists() {
                std::fs::copy(cache_directory().unwrap().join(name), path).unwrap();
            }
        }
        let bundle = load_adi_at(directory).await.unwrap();
        assert_eq!(bundle.kext.len(), 2_132_320);
    }
    #[test]
    fn invalid_assets_never_replace_cache_files() {
        let directory =
            std::env::temp_dir().join(format!("ipatool-invalid-assets-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("AppleMediaServices");
        std::fs::write(&path, b"existing").unwrap();
        let bundle = Bundle {
            apple_media_services: vec![],
            commerce: vec![],
            core_fp: vec![],
            core_fp_icxs: vec![],
        };
        assert!(install(&directory, &bundle).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"existing");
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    #[ignore = "extracts pinned public IPSW ranges and verifies exact Go framework hashes"]
    fn live_extract_matches_go_assets() {
        let bundle = extract().unwrap();
        assert_eq!(bundle.apple_media_services.len(), FILES[0].1);
    }
    #[test]
    #[ignore = "requires local verified macOS 27 assets; writes only a temporary cache"]
    fn live_cache_install_round_trip() {
        let bundle = load_verified(&cache_directory().unwrap()).unwrap();
        let mut random = [0; 8];
        getrandom::fill(&mut random).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "ipatool-asset-install-{:016x}",
            u64::from_le_bytes(random)
        ));
        private_directory(&directory).unwrap();
        install(&directory, &bundle).unwrap();
        let installed = load_at(&directory).unwrap();
        assert_eq!(hex_digest(&installed.apple_media_services), FILES[0].2);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 4);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
                0o700
            );
            for (name, _, _) in FILES {
                assert_eq!(
                    std::fs::metadata(directory.join(name))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o600
                );
            }
        }
        std::fs::remove_dir_all(directory).unwrap();
    }
}
