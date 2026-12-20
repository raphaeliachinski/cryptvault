use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use cryptvault::crypto::CipherSpec;
use cryptvault::error::Error;
use cryptvault::fsops;
use cryptvault::kdf::{Credentials, KdfParams};
use cryptvault::volume::{
    self, CreateOptions, HeaderSlot, OpenOptionsV, SLOT_SIZE, Unlock, Volume,
};

const MB: u64 = 1 << 20;
const NOKF: &[&Path] = &[];

fn creds(pw: &str) -> Credentials {
    Credentials::new(pw.as_bytes(), NOKF).unwrap()
}

fn make(dir: &Path, size: u64, hidden: Option<(u64, &Credentials)>, cipher: &str) -> PathBuf {
    let p = dir.join("v.cvl");
    let outer = creds("externa");
    volume::create(
        &p,
        &CreateOptions {
            size,
            cipher: CipherSpec::parse(cipher).unwrap(),
            outer: &outer,
            hidden,
            kdf: KdfParams::TEST,
            label: "TESTE",
        },
        |_, _| {},
    )
    .unwrap();
    p
}

fn open<'a>(
    p: &Path,
    c: &'a Credentials,
    protect: Option<&'a Credentials>,
) -> Result<Volume, Error> {
    Volume::open(
        p,
        &OpenOptionsV {
            unlock: Unlock::Password(c),
            kdf: KdfParams::TEST,
            read_only: false,
            use_backup: false,
            protect_hidden: protect,
        },
    )
}

#[test]
fn files_roundtrip_all_ciphers() {
    for cipher in [
        "aes",
        "twofish",
        "serpent",
        "aes-twofish-serpent",
        "serpent-aes",
    ] {
        let d = tempfile::tempdir().unwrap();
        let p = make(d.path(), 8 * MB, None, cipher);
        let data: Vec<u8> = (0..300_000u32).map(|i| (i * 31 % 251) as u8).collect();
        {
            let v = open(&p, &creds("externa"), None).unwrap();
            let fs = fsops::mount(v.device().unwrap()).unwrap();
            fsops::mkdir(&fs, "/docs/sub").unwrap();
            fsops::write_bytes(&fs, "/docs/sub/a.bin", &data).unwrap();
            fs.unmount().unwrap();
        }
        let v = open(&p, &creds("externa"), None).unwrap();
        assert_eq!(v.header.cipher.name().to_lowercase(), cipher);
        let fs = fsops::mount(v.device().unwrap()).unwrap();
        assert_eq!(fsops::read_to_vec(&fs, "docs/sub/a.bin").unwrap(), data);
        // nenhum trecho do texto puro aparece no arquivo cifrado
        let raw = std::fs::read(&p).unwrap();
        assert!(!raw.windows(64).any(|w| w == &data[1000..1064]));
    }
}

#[test]
fn wrong_password_fails() {
    let d = tempfile::tempdir().unwrap();
    let p = make(d.path(), 4 * MB, None, "aes");
    assert!(matches!(
        open(&p, &creds("errada"), None),
        Err(Error::WrongCredentials)
    ));
}

#[test]
fn unaligned_device_io_matches_model() {
    let d = tempfile::tempdir().unwrap();
    let p = make(d.path(), 4 * MB, None, "aes-twofish-serpent");
    let v = open(&p, &creds("externa"), None).unwrap();
    let mut dev = v.device().unwrap();
    let size = dev.size() as usize;
    let mut model = vec![0u8; size];
    dev.read_exact(&mut model).unwrap();
    let mut seed = 12345u64;
    let mut rnd = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for i in 0..400 {
        let (mut off, mut len) = ((rnd() as usize) % size, (rnd() as usize) % 20_000);
        if i % 3 == 0 {
            // escritas grandes e alinhadas (caminho direto, sem cache)
            off = off / 4096 * 4096;
            len = ((rnd() as usize) % 64 + 2) * 4096;
        }
        let len = len.min(size - off);
        let chunk: Vec<u8> = (0..len).map(|_| rnd() as u8).collect();
        dev.seek(SeekFrom::Start(off as u64)).unwrap();
        dev.write_all(&chunk).unwrap();
        model[off..off + len].copy_from_slice(&chunk);
    }
    let mut back = vec![0u8; size];
    dev.seek(SeekFrom::Start(0)).unwrap();
    dev.read_exact(&mut back).unwrap();
    assert!(back == model, "leitura com cache diverge do modelo");
    drop(dev);
    drop(v);
    // Reabre: o que foi persistido em disco deve bater com o modelo.
    let v = open(&p, &creds("externa"), None).unwrap();
    let mut dev = v.device().unwrap();
    let mut back = vec![0u8; size];
    dev.read_exact(&mut back).unwrap();
    assert!(back == model, "conteúdo persistido diverge do modelo");
}

#[test]
fn hidden_volume_plausible_deniability_and_protection() {
    let d = tempfile::tempdir().unwrap();
    let hidden = creds("oculta");
    let p = make(
        d.path(),
        16 * MB,
        Some((6 * MB, &hidden)),
        "aes-twofish-serpent",
    );

    // Grava segredo no oculto
    {
        let v = open(&p, &hidden, None).unwrap();
        assert_eq!(v.slot, HeaderSlot::Hidden);
        assert!(v.header.is_hidden());
        let fs = fsops::mount(v.device().unwrap()).unwrap();
        fsops::write_bytes(&fs, "segredo.txt", b"dados ocultos").unwrap();
        fs.unmount().unwrap();
    }
    // Externo abre normalmente e não "vê" o oculto
    {
        let v = open(&p, &creds("externa"), None).unwrap();
        assert_eq!(v.slot, HeaderSlot::Outer);
        assert!(!v.header.is_hidden());
        let fs = fsops::mount(v.device().unwrap()).unwrap();
        assert!(fsops::list(&fs, "/").unwrap().is_empty());
        fsops::write_bytes(&fs, "isca.txt", &vec![1u8; 100_000]).unwrap();
        fs.unmount().unwrap();
    }
    // Com proteção: encher o externo dispara o bloqueio antes de tocar no oculto
    {
        let v = open(&p, &creds("externa"), Some(&hidden)).unwrap();
        assert!(v.is_hidden_protected());
        let fs = fsops::mount(v.device().unwrap()).unwrap();
        let big = vec![7u8; 12 * MB as usize];
        let err = fsops::write_bytes(&fs, "grande.bin", &big).unwrap_err();
        assert!(format!("{err:#}").contains("volume oculto"), "{err:#}");
        drop(fs);
    }
    // O oculto continua íntegro
    {
        let v = open(&p, &hidden, None).unwrap();
        let fs = fsops::mount(v.device().unwrap()).unwrap();
        assert_eq!(
            fsops::read_to_vec(&fs, "segredo.txt").unwrap(),
            b"dados ocultos"
        );
    }
    // Senha do oculto errada na proteção é rejeitada
    assert!(open(&p, &creds("externa"), Some(&creds("nada"))).is_err());
}

#[test]
fn hidden_slot_is_random_without_hidden_volume() {
    // Sem volume oculto o slot do cabeçalho oculto é ruído; com volume oculto, também.
    // Teste estatístico simples: distribuição de bytes próxima da uniforme.
    let d = tempfile::tempdir().unwrap();
    let p = make(d.path(), 4 * MB, None, "aes");
    let raw = std::fs::read(&p).unwrap();
    for region in [
        &raw[..SLOT_SIZE as usize],
        &raw[SLOT_SIZE as usize..2 * SLOT_SIZE as usize],
    ] {
        let mut hist = [0u32; 256];
        for &b in region {
            hist[b as usize] += 1;
        }
        let expected = region.len() as f64 / 256.0;
        let chi2: f64 = hist
            .iter()
            .map(|&o| (o as f64 - expected).powi(2) / expected)
            .sum();
        assert!(chi2 < 400.0, "chi² = {chi2}");
    }
}

#[test]
fn change_password_keeps_data_and_backup_header_works() {
    let d = tempfile::tempdir().unwrap();
    let p = make(d.path(), 4 * MB, None, "serpent");
    {
        let v = open(&p, &creds("externa"), None).unwrap();
        let fs = fsops::mount(v.device().unwrap()).unwrap();
        fsops::write_bytes(&fs, "x.txt", b"conteudo").unwrap();
        fs.unmount().unwrap();
    }
    let mut v = open(&p, &creds("externa"), None).unwrap();
    v.change_credentials(&creds("nova"), KdfParams::TEST)
        .unwrap();
    drop(v);
    assert!(open(&p, &creds("externa"), None).is_err());

    // Corrompe o cabeçalho principal; a cópia de segurança ainda abre.
    {
        let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        f.write_all(&[0u8; 512]).unwrap();
    }
    assert!(open(&p, &creds("nova"), None).is_err());
    let c = creds("nova");
    let mut v = Volume::open(
        &p,
        &OpenOptionsV {
            unlock: Unlock::Password(&c),
            kdf: KdfParams::TEST,
            read_only: false,
            use_backup: true,
            protect_hidden: None,
        },
    )
    .unwrap();
    v.restore_primary_header().unwrap();
    drop(v);
    let v = open(&p, &c, None).unwrap();
    let fs = fsops::mount(v.device().unwrap()).unwrap();
    assert_eq!(fsops::read_to_vec(&fs, "x.txt").unwrap(), b"conteudo");
}

#[test]
fn keyfiles_required() {
    let d = tempfile::tempdir().unwrap();
    let kf = d.path().join("chave");
    std::fs::write(&kf, b"0123456789abcdef0123456789abcdef").unwrap();
    let p = d.path().join("k.cvl");
    let c = Credentials::new(b"pw", &[&kf]).unwrap();
    volume::create(
        &p,
        &CreateOptions {
            size: 4 * MB,
            cipher: CipherSpec::default(),
            outer: &c,
            hidden: None,
            kdf: KdfParams::TEST,
            label: "K",
        },
        |_, _| {},
    )
    .unwrap();
    assert!(open(&p, &creds("pw"), None).is_err());
    assert!(open(&p, &c, None).is_ok());
}

#[test]
fn hidden_too_large_rejected() {
    let d = tempfile::tempdir().unwrap();
    let h = creds("oculta");
    let outer = creds("externa");
    let err = volume::create(
        &d.path().join("x.cvl"),
        &CreateOptions {
            size: 8 * MB,
            cipher: CipherSpec::default(),
            outer: &outer,
            hidden: Some((8 * MB, &h)),
            kdf: KdfParams::TEST,
            label: "X",
        },
        |_, _| {},
    );
    assert!(err.is_err());
    assert!(
        !d.path().join("x.cvl").exists(),
        "arquivo parcial deve ser removido"
    );
}
