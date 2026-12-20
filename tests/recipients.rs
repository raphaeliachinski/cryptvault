//! Testes das vagas de destinatário (fase 1 de `docs/proposta-chave-publica-pq.md`).

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use cryptvault::crypto::CipherSpec;
use cryptvault::error::Error;
use cryptvault::fsops;
use cryptvault::identity::Identity;
use cryptvault::kdf::{Credentials, KdfParams};
use cryptvault::keyslot::{AREA_END, NUM_SLOTS, SLOT_LEN, SLOTS_OFF};
use cryptvault::volume::{
    self, CreateOptions, HeaderSlot, OpenOptionsV, OpenedBy, SLOT_SIZE, Unlock, Volume,
};

const MB: u64 = 1 << 20;
const NOKF: &[&Path] = &[];

fn creds(pw: &str) -> Credentials {
    Credentials::new(pw.as_bytes(), NOKF).unwrap()
}

fn make(dir: &Path, hidden: Option<(u64, &Credentials)>) -> PathBuf {
    let p = dir.join("v.cvl");
    volume::create(
        &p,
        &CreateOptions {
            size: 8 * MB,
            cipher: CipherSpec::parse("aes-serpent").unwrap(),
            outer: &creds("externa"),
            hidden,
            kdf: KdfParams::TEST,
            label: "TESTE",
        },
        |_, _| {},
    )
    .unwrap();
    p
}

fn open_with(
    p: &Path,
    unlock: Unlock,
    backup: bool,
    protect: Option<&Credentials>,
) -> Result<Volume, Error> {
    Volume::open(
        p,
        &OpenOptionsV {
            unlock,
            kdf: KdfParams::TEST,
            read_only: false,
            use_backup: backup,
            protect_hidden: protect,
        },
    )
}

fn pw(p: &Path, s: &str) -> Result<Volume, Error> {
    open_with(p, Unlock::Password(&creds(s)), false, None)
}

fn id(p: &Path, i: &Identity) -> Result<Volume, Error> {
    open_with(p, Unlock::Identity(i), false, None)
}

fn write_file(v: &Volume, name: &str, data: &[u8]) {
    let fs = fsops::mount(v.device().unwrap()).unwrap();
    fsops::write_bytes(&fs, name, data).unwrap();
    fs.unmount().unwrap();
}

fn read_file(v: &Volume, name: &str) -> Vec<u8> {
    let fs = fsops::mount(v.device().unwrap()).unwrap();
    fsops::read_to_vec(&fs, name).unwrap()
}

fn read_range(p: &Path, off: u64, len: u64) -> Vec<u8> {
    let mut f = std::fs::File::open(p).unwrap();
    let mut b = vec![0u8; len as usize];
    f.seek(SeekFrom::Start(off)).unwrap();
    f.read_exact(&mut b).unwrap();
    b
}

fn corrupt(p: &Path, off: u64, len: usize) {
    let mut f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
    f.seek(SeekFrom::Start(off)).unwrap();
    f.write_all(&vec![0u8; len]).unwrap();
}

#[test]
fn recipient_opens_same_data_as_password() {
    let d = tempfile::tempdir().unwrap();
    let p = make(d.path(), None);
    let ana = Identity::generate("Ana").unwrap();

    assert!(
        matches!(id(&p, &ana), Err(Error::NotARecipient)),
        "volume sem destinatários"
    );

    let mut v = pw(&p, "externa").unwrap();
    write_file(&v, "segredo.txt", b"dados do volume");
    let e = v.add_recipient(&ana.public_key(), "Ana").unwrap();
    assert_eq!((e.index, e.label.as_str()), (0, "Ana"));
    assert_eq!(e.fingerprint, ana.public_key().fingerprint());
    drop(v);

    let mut v = id(&p, &ana).unwrap();
    assert_eq!(v.opened_by, OpenedBy::Recipient(0));
    assert_eq!(v.slot, HeaderSlot::Outer);
    assert_eq!(read_file(&v, "segredo.txt"), b"dados do volume");
    let list = v.recipients().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].label, "Ana");
    // Quem abre por identidade também grava.
    write_file(&v, "da-ana.txt", b"oi");
    drop(v);

    let v = pw(&p, "externa").unwrap();
    assert_eq!(v.opened_by, OpenedBy::Password);
    assert_eq!(read_file(&v, "da-ana.txt"), b"oi");

    let bia = Identity::generate("Bia").unwrap();
    assert!(
        matches!(id(&p, &bia), Err(Error::NotARecipient)),
        "identidade sem vaga"
    );
}

#[test]
fn password_change_and_recipient_removal_are_independent() {
    let d = tempfile::tempdir().unwrap();
    let p = make(d.path(), None);
    let ana = Identity::generate("Ana").unwrap();
    let bia = Identity::generate("Bia").unwrap();
    let mut v = pw(&p, "externa").unwrap();
    v.add_recipient(&ana.public_key(), "Ana").unwrap();
    v.add_recipient(&bia.public_key(), "Bia").unwrap();
    drop(v);

    // Recuperação: abre por identidade e define uma senha nova.
    let mut v = id(&p, &bia).unwrap();
    v.change_credentials(&creds("nova"), KdfParams::TEST)
        .unwrap();
    drop(v);
    assert!(pw(&p, "externa").is_err());
    pw(&p, "nova").unwrap();
    id(&p, &ana).unwrap();
    id(&p, &bia).unwrap();

    // Remover a Ana não afeta a senha nem a Bia.
    let mut v = pw(&p, "nova").unwrap();
    let removed = v.remove_recipient(0).unwrap();
    assert_eq!(removed.label, "Ana");
    assert!(v.remove_recipient(0).is_err(), "vaga já vazia");
    assert_eq!(v.recipients().unwrap().len(), 1);
    drop(v);
    assert!(matches!(id(&p, &ana), Err(Error::NotARecipient)));
    assert_eq!(id(&p, &bia).unwrap().opened_by, OpenedBy::Recipient(1));
    pw(&p, "nova").unwrap();

    // A vaga liberada é reaproveitada.
    let caio = Identity::generate("Caio").unwrap();
    let mut v = pw(&p, "nova").unwrap();
    assert_eq!(
        v.add_recipient(&caio.public_key(), "Caio").unwrap().index,
        0
    );
}

#[test]
fn duplicate_and_full_are_rejected() {
    let d = tempfile::tempdir().unwrap();
    let p = make(d.path(), None);
    let mut v = pw(&p, "externa").unwrap();
    let ids: Vec<Identity> = (0..NUM_SLOTS)
        .map(|i| Identity::generate(&format!("p{i}")).unwrap())
        .collect();
    for (i, x) in ids.iter().enumerate() {
        assert_eq!(v.add_recipient(&x.public_key(), "x").unwrap().index, i);
    }
    assert!(
        v.add_recipient(&ids[3].public_key(), "de novo").is_err(),
        "duplicado"
    );
    let extra = Identity::generate("extra").unwrap();
    assert!(
        v.add_recipient(&extra.public_key(), "extra").is_err(),
        "sem vagas"
    );
    drop(v);
    for (i, x) in ids.iter().enumerate() {
        assert_eq!(id(&p, x).unwrap().opened_by, OpenedBy::Recipient(i));
    }
}

#[test]
fn tampered_slot_fails_alone() {
    let d = tempfile::tempdir().unwrap();
    let p = make(d.path(), None);
    let ana = Identity::generate("Ana").unwrap();
    let bia = Identity::generate("Bia").unwrap();
    let mut v = pw(&p, "externa").unwrap();
    v.add_recipient(&ana.public_key(), "Ana").unwrap();
    v.add_recipient(&bia.public_key(), "Bia").unwrap();
    drop(v);

    // Adultera um byte do corpo cifrado da vaga da Ana no cabeçalho principal.
    let off = SLOTS_OFF + 1300;
    let mut b = read_range(&p, off, 1);
    b[0] ^= 0x40;
    let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
    f.seek(SeekFrom::Start(off)).unwrap();
    f.write_all(&b).unwrap();
    drop(f);

    assert!(matches!(id(&p, &ana), Err(Error::NotARecipient)));
    id(&p, &bia).unwrap();
    pw(&p, "externa").unwrap();
    // A cópia de segurança da vaga da Ana continua intacta.
    let v = open_with(&p, Unlock::Identity(&ana), true, None).unwrap();
    assert_eq!(v.opened_by, OpenedBy::Recipient(0));
}

#[test]
fn slot_moved_to_another_position_fails() {
    let d = tempfile::tempdir().unwrap();
    let p = make(d.path(), None);
    let ana = Identity::generate("Ana").unwrap();
    let mut v = pw(&p, "externa").unwrap();
    v.add_recipient(&ana.public_key(), "Ana").unwrap();
    v.remove_recipient(0).ok(); // libera a vaga 0 de novo...
    v.add_recipient(&ana.public_key(), "Ana").unwrap(); // ...e grava uma vaga nova nela
    drop(v);
    let slot0 = read_range(&p, SLOTS_OFF, SLOT_LEN as u64);
    // Move a vaga 0 para a posição 5 e apaga a original, nas duas cópias.
    let size = std::fs::metadata(&p).unwrap().len();
    for base in [0, size - 2 * SLOT_SIZE] {
        let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        f.seek(SeekFrom::Start(base + SLOTS_OFF + 5 * SLOT_LEN as u64))
            .unwrap();
        f.write_all(&slot0).unwrap();
        drop(f);
        corrupt(&p, base + SLOTS_OFF, SLOT_LEN);
    }
    assert!(matches!(id(&p, &ana), Err(Error::NotARecipient)));
}

#[test]
fn hidden_volume_is_untouched_and_refuses_recipients() {
    let d = tempfile::tempdir().unwrap();
    let hc = creds("oculta");
    let p = make(d.path(), Some((2 * MB, &hc)));
    let size = std::fs::metadata(&p).unwrap().len();
    {
        let v = pw(&p, "oculta").unwrap();
        write_file(&v, "oculto.txt", b"ninguem sabe");
    }
    let hidden_hdr = read_range(&p, SLOT_SIZE, SLOT_SIZE);
    let hidden_bak = read_range(&p, size - SLOT_SIZE, SLOT_SIZE);

    // O volume oculto não aceita destinatários.
    let mut v = pw(&p, "oculta").unwrap();
    assert_eq!(v.slot, HeaderSlot::Hidden);
    assert!(
        v.add_recipient(&Identity::generate("x").unwrap().public_key(), "x")
            .is_err()
    );
    assert!(v.recipients().unwrap().is_empty());
    drop(v);

    // Mexer nas vagas do externo (aberto por identidade, com proteção) não toca o oculto.
    let ana = Identity::generate("Ana").unwrap();
    pw(&p, "externa")
        .unwrap()
        .add_recipient(&ana.public_key(), "Ana")
        .unwrap();
    let v = open_with(&p, Unlock::Identity(&ana), false, Some(&hc)).unwrap();
    assert!(v.is_hidden_protected());
    write_file(&v, "externo.txt", b"visivel");
    drop(v);
    let mut v = pw(&p, "externa").unwrap();
    v.remove_recipient(0).unwrap();
    drop(v);

    assert_eq!(read_range(&p, SLOT_SIZE, SLOT_SIZE), hidden_hdr);
    assert_eq!(read_range(&p, size - SLOT_SIZE, SLOT_SIZE), hidden_bak);
    assert_eq!(
        read_file(&pw(&p, "oculta").unwrap(), "oculto.txt"),
        b"ninguem sabe"
    );
}

#[test]
fn restore_header_from_backup_with_identity() {
    let d = tempfile::tempdir().unwrap();
    let p = make(d.path(), None);
    let ana = Identity::generate("Ana").unwrap();
    pw(&p, "externa")
        .unwrap()
        .add_recipient(&ana.public_key(), "Ana")
        .unwrap();

    // Destrói o cabeçalho principal inteiro (senha + vagas + diretório).
    corrupt(&p, 0, AREA_END as usize);
    assert!(pw(&p, "externa").is_err());
    assert!(id(&p, &ana).is_err());

    let mut v = open_with(&p, Unlock::Identity(&ana), true, None).unwrap();
    assert_eq!(v.recipients().unwrap().len(), 1, "diretório lido da cópia");
    v.restore_primary_header().unwrap();
    drop(v);
    pw(&p, "externa").unwrap();
    assert_eq!(id(&p, &ana).unwrap().recipients().unwrap()[0].label, "Ana");

    // Restaurar exige abrir pela cópia de segurança.
    assert!(pw(&p, "externa").unwrap().restore_primary_header().is_err());
}

/// Sem destinatários, o slot de cabeçalho é só ruído; depois de remover todos, as vagas
/// voltam a ser ruído (o diretório cifrado também parece ruído).
#[test]
fn header_area_looks_random_without_recipients() {
    fn chi2(b: &[u8]) -> f64 {
        let mut hist = [0u64; 256];
        for &x in b {
            hist[x as usize] += 1;
        }
        let expected = b.len() as f64 / 256.0;
        hist.iter()
            .map(|&o| (o as f64 - expected).powi(2) / expected)
            .sum()
    }
    let d = tempfile::tempdir().unwrap();
    let p = make(d.path(), None);
    let ids: Vec<Identity> = (0..3)
        .map(|i| Identity::generate(&i.to_string()).unwrap())
        .collect();
    let mut v = pw(&p, "externa").unwrap();
    for x in &ids {
        v.add_recipient(&x.public_key(), "x").unwrap();
    }
    for i in 0..3 {
        v.remove_recipient(i).unwrap();
    }
    drop(v);
    let area = read_range(&p, 0, SLOT_SIZE);
    let c = chi2(&area);
    assert!(c < 400.0, "chi² = {c}");
    for x in &ids {
        assert!(matches!(id(&p, x), Err(Error::NotARecipient)));
    }
}
