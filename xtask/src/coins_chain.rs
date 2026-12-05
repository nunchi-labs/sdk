use clap::Args;
use nunchi_coins_chain::testnet::{
    generate_local_testnet, LocalTestnetConfig, LocalTestnetManifest,
};
use std::{
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
};

const DEFAULT_BASE_METRICS_PORT: u16 = 9_090;

#[derive(Debug, Args)]
pub struct Generate {
    #[arg(long, default_value_t = 4)]
    pub validators: u32,
    #[arg(long, default_value_t = 0)]
    pub secondaries: u32,
    #[arg(long, default_value = "testnet")]
    pub out: PathBuf,
    #[arg(long, default_value_t = 30_000)]
    pub base_port: u16,
    #[arg(long, default_value_t = 8_545)]
    pub base_rpc_port: u16,
    #[arg(long, default_value_t = DEFAULT_BASE_METRICS_PORT)]
    pub base_metrics_port: u16,
    #[arg(long, default_value_t = IpAddr::V4(Ipv4Addr::LOCALHOST))]
    pub bind_ip: IpAddr,
    #[arg(long)]
    pub public_host: Vec<IpAddr>,
    #[arg(long)]
    pub storage_dir: Option<PathBuf>,
    #[arg(long)]
    pub genesis_path: Option<PathBuf>,
    #[arg(long)]
    pub indexer_url: Option<String>,
    #[arg(long, default_value_t = 0)]
    pub seed: u64,
}

impl Generate {
    pub fn local(
        validators: u32,
        out: PathBuf,
        base_port: u16,
        base_rpc_port: u16,
        base_metrics_port: u16,
        seed: u64,
    ) -> Self {
        Self {
            validators,
            secondaries: 0,
            out,
            base_port,
            base_rpc_port,
            base_metrics_port,
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            public_host: Vec::new(),
            storage_dir: None,
            genesis_path: None,
            indexer_url: None,
            seed,
        }
    }

    pub fn run(self) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let out = normalize_required_path(self.out)?;
        let manifest_path = manifest_path(&out);
        let storage_dir = normalize_path(self.storage_dir)?;
        let genesis_path = normalize_path(self.genesis_path)?;
        let mut manifest = generate_local_testnet(LocalTestnetConfig {
            validators: self.validators,
            secondaries: self.secondaries,
            base_port: self.base_port,
            base_rpc_port: self.base_rpc_port,
            base_metrics_port: self.base_metrics_port,
            base_data_dir: out,
            bind_ip: self.bind_ip,
            public_ips: (!self.public_host.is_empty()).then_some(self.public_host),
            storage_dir,
            genesis_path,
            indexer_url: self.indexer_url,
            seed: self.seed,
        })?;
        manifest.executable_path = coins_chain_executable();
        manifest.write(&manifest_path)?;
        Ok(manifest_path)
    }
}

pub fn manifest_path(dir: &Path) -> PathBuf {
    dir.join(LocalTestnetManifest::FILE_NAME)
}

fn coins_chain_executable() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(|parent| parent.join("coins-chain-node")))
        .unwrap_or_else(|| PathBuf::from("coins-chain-node"))
}

fn normalize_required_path(path: PathBuf) -> Result<PathBuf, std::io::Error> {
    if path.is_absolute() {
        Ok(path)
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

fn normalize_path(path: Option<PathBuf>) -> Result<Option<PathBuf>, std::io::Error> {
    path.map(normalize_required_path).transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_paths_resolves_relative_and_preserves_absolute() {
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            normalize_required_path(PathBuf::from("testnet")).unwrap(),
            cwd.join("testnet")
        );
        let abs = std::env::temp_dir().join("xtask-abs");
        assert_eq!(normalize_required_path(abs.clone()).unwrap(), abs);
        assert_eq!(normalize_path(None).unwrap(), None);
        assert_eq!(
            normalize_path(Some(PathBuf::from("storage"))).unwrap(),
            Some(cwd.join("storage"))
        );
        assert_eq!(normalize_path(Some(abs.clone())).unwrap(), Some(abs));
    }
}
