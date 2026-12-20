//! Layout do arquivo-volume, criação/abertura e o dispositivo de blocos criptografado.
//!
//! ```text
//! offset                         conteúdo
//! 0                              cabeçalho do volume externo (slot de 64 KiB;
//!                                  vagas de destinatário em 4096..21032, ver `keyslot`)
//! 64 KiB                         cabeçalho do volume oculto  (ou ruído aleatório)
//! 128 KiB                        área de dados do volume externo
//!   ...                            (o volume oculto, se existir, ocupa o FIM desta área)
//! tamanho - 128 KiB              cópia de segurança do cabeçalho externo
//! tamanho - 64 KiB               cópia de segurança do cabeçalho oculto (ou ruído)
//! ```
//!
//! Todo o arquivo é preenchido com bytes aleatórios na criação, então não há
//! como distinguir "espaço livre do volume externo" de "dados do volume oculto".

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::Path;

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use zeroize::Zeroizing;

use crate::crypto::{Cascade, CipherSpec, XTS_KEY_LEN};
use crate::error::{Error, Result, random_bytes};
use crate::header::{FLAG_HIDDEN, HEADER_LEN, Header, MASTER_KEY_LEN};
use crate::identity::{Identity, RecipientKey};
use crate::kdf::{Credentials, KdfParams};
use crate::keyslot::{self, Directory, NUM_SLOTS, RecipientEntry, SLOT_LEN};

pub const SLOT_SIZE: u64 = 64 * 1024;
pub const SECTOR_SIZE: u32 = 4096;
/// Tamanho mínimo da área de dados de qualquer volume.
pub const MIN_DATA_SIZE: u64 = 1024 * 1024;
/// Quanto do volume externo precisa ficar livre do volume oculto.
const MIN_OUTER_RESERVED: u64 = 1024 * 1024;
/// Setores processados por chamada de E/S (1 MiB com setores de 4 KiB).
const CHUNK_SECTORS: u64 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderSlot {
    Outer,
    Hidden,
}

impl HeaderSlot {
    fn offset(self, file_size: u64, backup: bool) -> u64 {
        match (self, backup) {
            (Self::Outer, false) => 0,
            (Self::Hidden, false) => SLOT_SIZE,
            (Self::Outer, true) => file_size - 2 * SLOT_SIZE,
            (Self::Hidden, true) => file_size - SLOT_SIZE,
        }
    }
}

pub struct CreateOptions<'a> {
    pub size: u64,
    pub cipher: CipherSpec,
    pub outer: &'a Credentials,
    /// Tamanho e credenciais do volume oculto, se houver.
    pub hidden: Option<(u64, &'a Credentials)>,
    pub kdf: KdfParams,
    pub label: &'a str,
}

/// Cria um novo volume. Falha se o arquivo já existir.
pub fn create(path: &Path, opts: &CreateOptions, mut progress: impl FnMut(u64, u64)) -> Result<()> {
    let ss = SECTOR_SIZE as u64;
    let size = opts.size / ss * ss;
    if size < 4 * SLOT_SIZE + MIN_DATA_SIZE {
        return Err(Error::InvalidArgument(format!(
            "volume muito pequeno: mínimo de {} bytes",
            4 * SLOT_SIZE + MIN_DATA_SIZE
        )));
    }
    let outer_off = 2 * SLOT_SIZE;
    let outer_size = size - 4 * SLOT_SIZE;

    let hidden_layout = match opts.hidden {
        None => None,
        Some((hsize, creds)) => {
            let hsize = hsize / ss * ss;
            if hsize < MIN_DATA_SIZE {
                return Err(Error::InvalidArgument(format!(
                    "volume oculto muito pequeno: mínimo de {MIN_DATA_SIZE} bytes"
                )));
            }
            let reserved = MIN_OUTER_RESERVED.max(outer_size / 20);
            if hsize + reserved > outer_size {
                return Err(Error::InvalidArgument(format!(
                    "volume oculto grande demais: máximo de {} bytes para este volume externo",
                    (outer_size - reserved) / ss * ss
                )));
            }
            Some((outer_off + outer_size - hsize, hsize, creds))
        }
    };

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)?;
    let result = (|| {
        fill_random(&mut file, size, &mut progress)?;

        let outer = new_header(&opts.cipher, outer_off, outer_size, 0)?;
        write_header_pair(
            &mut file,
            size,
            HeaderSlot::Outer,
            &outer,
            opts.outer,
            opts.kdf,
        )?;
        format_fat(&mut file, &outer, opts.label)?;

        if let Some((hoff, hsize, hcreds)) = hidden_layout {
            let hidden = new_header(&opts.cipher, hoff, hsize, FLAG_HIDDEN)?;
            write_header_pair(
                &mut file,
                size,
                HeaderSlot::Hidden,
                &hidden,
                hcreds,
                opts.kdf,
            )?;
            format_fat(&mut file, &hidden, opts.label)?;
        }
        file.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        drop(file);
        let _ = std::fs::remove_file(path);
    }
    result
}

fn new_header(cipher: &CipherSpec, data_offset: u64, data_size: u64, flags: u32) -> Result<Header> {
    let mut master_keys = [0u8; MASTER_KEY_LEN];
    random_bytes(&mut master_keys)?;
    Ok(Header {
        cipher: cipher.clone(),
        sector_size: SECTOR_SIZE,
        data_offset,
        data_size,
        flags,
        master_keys,
    })
}

fn write_header_pair(
    file: &mut File,
    file_size: u64,
    slot: HeaderSlot,
    header: &Header,
    creds: &Credentials,
    kdf: KdfParams,
) -> Result<()> {
    // Cada cópia é selada separadamente (sal e nonce próprios).
    for backup in [false, true] {
        let raw = header.seal(creds, kdf)?;
        file.seek(SeekFrom::Start(slot.offset(file_size, backup)))?;
        file.write_all(&raw)?;
    }
    Ok(())
}

fn format_fat(file: &mut File, header: &Header, label: &str) -> Result<()> {
    let mut dev = VolumeDevice::wrap(DevInner::new(file.try_clone()?, header, false));
    let mut lbl = [b' '; 11];
    for (d, s) in lbl
        .iter_mut()
        .zip(label.bytes().filter(|b| b.is_ascii_graphic() || *b == b' '))
    {
        *d = s.to_ascii_uppercase();
    }
    fatfs::format_volume(
        &mut dev,
        fatfs::FormatVolumeOptions::new().volume_label(lbl),
    )?;
    dev.flush()?;
    Ok(())
}

fn fill_random(file: &mut File, size: u64, progress: &mut impl FnMut(u64, u64)) -> Result<()> {
    // Fluxo ChaCha20 com chave aleatória do sistema: rápido e indistinguível de ruído.
    let mut seed = Zeroizing::new([0u8; 44]);
    random_bytes(&mut seed[..])?;
    let mut stream = ChaCha20::new_from_slices(&seed[..32], &seed[32..]).expect("tamanhos fixos");
    let mut buf = Zeroizing::new(vec![0u8; 1 << 20]);
    let mut done = 0u64;
    file.seek(SeekFrom::Start(0))?;
    while done < size {
        let n = (size - done).min(buf.len() as u64) as usize;
        buf[..n].fill(0);
        stream.apply_keystream(&mut buf[..n]);
        file.write_all(&buf[..n])?;
        done += n as u64;
        progress(done, size);
    }
    Ok(())
}

/// Como abrir o volume.
#[derive(Clone, Copy)]
pub enum Unlock<'a> {
    /// Senha + keyfiles (volume externo ou oculto).
    Password(&'a Credentials),
    /// Identidade de um destinatário (só volume externo).
    Identity(&'a Identity),
}

/// Por onde o volume foi aberto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenedBy {
    Password,
    /// Vaga de destinatário com este índice.
    Recipient(usize),
}

/// Um volume aberto (externo ou oculto).
pub struct Volume {
    file: File,
    file_size: u64,
    pub header: Header,
    pub slot: HeaderSlot,
    pub used_backup: bool,
    pub opened_by: OpenedBy,
    /// Faixa absoluta (no arquivo) protegida contra escrita: o volume oculto.
    protected: Option<Range<u64>>,
    read_only: bool,
}

pub struct OpenOptionsV<'a> {
    pub unlock: Unlock<'a>,
    pub kdf: KdfParams,
    pub read_only: bool,
    /// Usar as cópias de segurança dos cabeçalhos (fim do arquivo).
    pub use_backup: bool,
    /// Credenciais do volume oculto, para protegê-lo ao escrever no externo.
    pub protect_hidden: Option<&'a Credentials>,
}

impl Volume {
    pub fn open(path: &Path, o: &OpenOptionsV) -> Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(!o.read_only)
            .open(path)?;
        let file_size = file.metadata()?.len();
        if file_size < 4 * SLOT_SIZE + MIN_DATA_SIZE {
            return Err(Error::WrongCredentials);
        }

        let mut found = None;
        let mut opened_by = OpenedBy::Password;
        match o.unlock {
            Unlock::Password(creds) => {
                // Tenta primeiro o cabeçalho externo e depois o oculto. As duas tentativas
                // sempre custam um Argon2 cada quando a senha é do volume oculto, como no TrueCrypt.
                for slot in [HeaderSlot::Outer, HeaderSlot::Hidden] {
                    let raw = read_raw_header(&mut file, slot.offset(file_size, o.use_backup))?;
                    match Header::open(&raw, creds, o.kdf) {
                        Ok(h) => {
                            found = Some((h, slot));
                            break;
                        }
                        Err(Error::WrongCredentials) => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
            Unlock::Identity(id) => {
                // Só o cabeçalho externo tem vagas (fase 1). Tenta as 8: cada tentativa é
                // uma decapsulação X-Wing (frações de milissegundo), sem Argon2.
                let base = HeaderSlot::Outer.offset(file_size, o.use_backup);
                for i in 0..NUM_SLOTS {
                    let raw = read_slot(&mut file, base, i)?;
                    if let Some(h) = keyslot::open_slot(&raw, id, i)? {
                        found = Some((h, HeaderSlot::Outer));
                        opened_by = OpenedBy::Recipient(i);
                        break;
                    }
                }
            }
        }
        let (header, slot) = found.ok_or(match o.unlock {
            Unlock::Password(_) => Error::WrongCredentials,
            Unlock::Identity(_) => Error::NotARecipient,
        })?;
        validate_layout(&header, file_size)?;
        if (slot == HeaderSlot::Hidden) != header.is_hidden() {
            return Err(Error::CorruptHeader(
                "tipo de volume não corresponde à posição do cabeçalho",
            ));
        }

        let protected = match o.protect_hidden {
            None => None,
            Some(hcreds) => {
                if slot != HeaderSlot::Outer {
                    return Err(Error::InvalidArgument(
                        "a proteção de volume oculto só se aplica ao abrir o volume externo".into(),
                    ));
                }
                let raw = read_raw_header(
                    &mut file,
                    HeaderSlot::Hidden.offset(file_size, o.use_backup),
                )?;
                let h = Header::open(&raw, hcreds, o.kdf).map_err(|e| match e {
                    Error::WrongCredentials => Error::InvalidArgument(
                        "senha/keyfiles do volume oculto incorretos (ou não existe volume oculto)"
                            .into(),
                    ),
                    e => e,
                })?;
                validate_layout(&h, file_size)?;
                Some(h.data_offset..h.data_offset + h.data_size)
            }
        };

        Ok(Self {
            file,
            file_size,
            header,
            slot,
            used_backup: o.use_backup,
            opened_by,
            protected,
            read_only: o.read_only,
        })
    }

    pub fn is_hidden_protected(&self) -> bool {
        self.protected.is_some()
    }

    /// Dispositivo de blocos com o conteúdo descriptografado.
    pub fn device(&self) -> Result<VolumeDevice> {
        let mut d = DevInner::new(self.file.try_clone()?, &self.header, self.read_only);
        d.protected = self.protected.clone();
        Ok(VolumeDevice::wrap(d))
    }

    /// Troca senha/keyfiles. As chaves mestras (e portanto os dados) não mudam:
    /// apenas os dois cabeçalhos deste volume são selados de novo.
    pub fn change_credentials(&mut self, new: &Credentials, kdf: KdfParams) -> Result<()> {
        self.require_writable()?;
        write_header_pair(
            &mut self.file,
            self.file_size,
            self.slot,
            &self.header,
            new,
            kdf,
        )?;
        self.file.sync_all()?;
        Ok(())
    }

    /// Regrava o cabeçalho principal a partir da cópia de segurança (útil quando o
    /// principal está danificado e o volume foi aberto com `use_backup`). Copia os bytes
    /// da cópia, incluindo, no volume externo, as vagas e o diretório de destinatários.
    pub fn restore_primary_header(&mut self) -> Result<()> {
        self.require_writable()?;
        if !self.used_backup {
            return Err(Error::InvalidArgument(
                "abra o volume pela cópia de segurança do cabeçalho para restaurá-lo".into(),
            ));
        }
        let len = match self.slot {
            HeaderSlot::Outer => keyslot::AREA_END,
            HeaderSlot::Hidden => HEADER_LEN as u64,
        } as usize;
        let mut buf = vec![0u8; len];
        self.file
            .seek(SeekFrom::Start(self.slot.offset(self.file_size, true)))?;
        self.file.read_exact(&mut buf)?;
        self.file
            .seek(SeekFrom::Start(self.slot.offset(self.file_size, false)))?;
        self.file.write_all(&buf)?;
        self.file.sync_all()?;
        Ok(())
    }

    fn require_writable(&self) -> Result<()> {
        if self.read_only {
            return Err(Error::InvalidArgument(
                "volume aberto somente leitura".into(),
            ));
        }
        Ok(())
    }

    fn require_outer(&self) -> Result<()> {
        if self.slot != HeaderSlot::Outer {
            return Err(Error::InvalidArgument(
                "volumes ocultos não aceitam destinatários (eles revelariam que o volume oculto existe)"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Lê o diretório de destinatários (da cópia em uso; se estiver danificada, da outra).
    /// Volume sem diretório = nenhum destinatário.
    fn load_directory(&mut self) -> Result<Directory> {
        for backup in [self.used_backup, !self.used_backup] {
            let mut raw = [0u8; keyslot::DIR_LEN];
            let off = HeaderSlot::Outer.offset(self.file_size, backup) + keyslot::DIR_OFF;
            self.file.seek(SeekFrom::Start(off))?;
            self.file.read_exact(&mut raw)?;
            if let Some(d) = Directory::open(&raw, &self.header.master_keys) {
                return Ok(d);
            }
        }
        Ok(Directory::default())
    }

    /// Grava uma vaga e o diretório nas duas cópias do cabeçalho externo.
    fn write_slot_and_dir(
        &mut self,
        index: usize,
        slot: &[u8; SLOT_LEN],
        dir: &Directory,
    ) -> Result<()> {
        for backup in [false, true] {
            let base = HeaderSlot::Outer.offset(self.file_size, backup);
            self.file.seek(SeekFrom::Start(
                base + keyslot::SLOTS_OFF + (index * SLOT_LEN) as u64,
            ))?;
            self.file.write_all(slot)?;
            let raw = dir.seal(&self.header.master_keys)?;
            self.file.seek(SeekFrom::Start(base + keyslot::DIR_OFF))?;
            self.file.write_all(&raw)?;
        }
        self.file.sync_all()?;
        Ok(())
    }

    /// Destinatários do volume (vazio para volumes ocultos).
    pub fn recipients(&mut self) -> Result<Vec<RecipientEntry>> {
        if self.slot != HeaderSlot::Outer {
            return Ok(Vec::new());
        }
        Ok(self.load_directory()?.entries())
    }

    /// Dá acesso ao volume para o dono desta chave pública.
    pub fn add_recipient(&mut self, rk: &RecipientKey, label: &str) -> Result<RecipientEntry> {
        self.require_writable()?;
        self.require_outer()?;
        let mut dir = self.load_directory()?;
        let fp = rk.fingerprint();
        if let Some(e) = dir.find(&fp) {
            return Err(Error::InvalidArgument(format!(
                "esta chave já é destinatária deste volume (vaga {}, \"{}\")",
                e.index, e.label
            )));
        }
        let index = dir.free_index().ok_or_else(|| {
            Error::InvalidArgument(format!(
                "todas as {NUM_SLOTS} vagas de destinatário estão ocupadas"
            ))
        })?;
        dir.set(index, label, fp);
        let slot = keyslot::seal_slot(&self.header, rk, index)?;
        self.write_slot_and_dir(index, &slot, &dir)?;
        Ok(dir.get(index).cloned().expect("acabou de ser definida"))
    }

    /// Remove o acesso de um destinatário: a vaga é sobrescrita com ruído nas duas cópias.
    /// Não desfaz o acesso que ele já teve (ver a proposta).
    pub fn remove_recipient(&mut self, index: usize) -> Result<RecipientEntry> {
        self.require_writable()?;
        self.require_outer()?;
        if index >= NUM_SLOTS {
            return Err(Error::InvalidArgument(format!(
                "vaga inválida: {index} (use 0 a {})",
                NUM_SLOTS - 1
            )));
        }
        let mut dir = self.load_directory()?;
        let entry = dir
            .get(index)
            .cloned()
            .ok_or_else(|| Error::InvalidArgument(format!("a vaga {index} está vazia")))?;
        dir.clear(index);
        let mut noise = [0u8; SLOT_LEN];
        random_bytes(&mut noise)?;
        self.write_slot_and_dir(index, &noise, &dir)?;
        Ok(entry)
    }
}

fn read_slot(file: &mut File, header_base: u64, index: usize) -> Result<[u8; SLOT_LEN]> {
    let mut raw = [0u8; SLOT_LEN];
    file.seek(SeekFrom::Start(
        header_base + keyslot::SLOTS_OFF + (index * SLOT_LEN) as u64,
    ))?;
    file.read_exact(&mut raw)?;
    Ok(raw)
}

fn read_raw_header(file: &mut File, offset: u64) -> Result<[u8; HEADER_LEN]> {
    let mut raw = [0u8; HEADER_LEN];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut raw)?;
    Ok(raw)
}

fn validate_layout(h: &Header, file_size: u64) -> Result<()> {
    let ss = h.sector_size as u64;
    let end = h
        .data_offset
        .checked_add(h.data_size)
        .ok_or(Error::CorruptHeader("área de dados inválida"))?;
    if h.data_offset < 2 * SLOT_SIZE
        || end > file_size.saturating_sub(2 * SLOT_SIZE)
        || !h.data_offset.is_multiple_of(ss)
        || !h.data_size.is_multiple_of(ss)
        || h.data_size == 0
    {
        return Err(Error::CorruptHeader(
            "área de dados fora dos limites do arquivo",
        ));
    }
    if h.cipher.0.len() * XTS_KEY_LEN > MASTER_KEY_LEN {
        return Err(Error::CorruptHeader("cascata inválida"));
    }
    Ok(())
}

/// Dispositivo de blocos (Read + Write + Seek) sobre a área de dados descriptografada.
/// Posições são relativas ao início da área de dados.
///
/// Mantém um cache de setores descriptografados com escrita adiada (write-back):
/// o FAT faz muitas escritas pequenas e repetidas nos mesmos setores (tabela de
/// alocação, diretórios), e sem cache cada uma custaria um ciclo completo de
/// ler + descriptografar + criptografar + gravar. Os dados pendentes vão para o
/// disco em `flush()` (chamado pelo fatfs ao desmontar) e no `Drop`.
struct DevInner {
    file: File,
    cascade: Cascade,
    data_offset: u64,
    data_size: u64,
    pos: u64,
    read_only: bool,
    protected: Option<Range<u64>>,
    /// Depois que a proteção dispara, o volume externo fica somente leitura.
    tripped: bool,
    cache: BTreeMap<u64, CachedSector>,
}

struct CachedSector {
    data: Zeroizing<Vec<u8>>,
    dirty: bool,
}

/// Máximo de setores no cache (8 MiB com setores de 4 KiB).
const CACHE_SECTORS: usize = 2048;

impl DevInner {
    fn new(file: File, h: &Header, read_only: bool) -> Self {
        Self {
            file,
            cascade: Cascade::new(&h.cipher, &h.master_keys, h.sector_size as usize),
            data_offset: h.data_offset,
            data_size: h.data_size,
            pos: 0,
            read_only,
            protected: None,
            tripped: false,
            cache: BTreeMap::new(),
        }
    }

    pub fn size(&self) -> u64 {
        self.data_size
    }

    pub fn protection_tripped(&self) -> bool {
        self.tripped
    }

    fn ss(&self) -> u64 {
        self.cascade.sector_size() as u64
    }

    /// Lê e descriptografa setores consecutivos do disco (índices absolutos no arquivo).
    fn disk_read(&mut self, first: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(first * self.ss()))?;
        self.file.read_exact(buf)?;
        self.cascade.decrypt(buf, first);
        Ok(())
    }

    /// Criptografa e grava setores consecutivos. `buf` é consumido (fica cifrado).
    fn disk_write(&mut self, first: u64, buf: &mut [u8]) -> io::Result<()> {
        self.cascade.encrypt(buf, first);
        self.file.seek(SeekFrom::Start(first * self.ss()))?;
        self.file.write_all(buf)
    }

    /// Grava no disco todos os setores pendentes, agrupando os consecutivos.
    fn flush_cache(&mut self) -> io::Result<()> {
        let ssz = self.ss() as usize;
        let dirty: Vec<u64> = self
            .cache
            .iter()
            .filter(|(_, c)| c.dirty)
            .map(|(&s, _)| s)
            .collect();
        let mut i = 0;
        while i < dirty.len() {
            let mut j = i + 1;
            while j < dirty.len()
                && dirty[j] == dirty[j - 1] + 1
                && (j - i) < CHUNK_SECTORS as usize
            {
                j += 1;
            }
            let mut buf = Zeroizing::new(Vec::with_capacity((j - i) * ssz));
            for s in &dirty[i..j] {
                buf.extend_from_slice(&self.cache[s].data);
            }
            self.disk_write(dirty[i], &mut buf)?;
            for s in &dirty[i..j] {
                self.cache.get_mut(s).unwrap().dirty = false;
            }
            i = j;
        }
        Ok(())
    }

    fn make_room(&mut self) -> io::Result<()> {
        if self.cache.len() >= CACHE_SECTORS {
            self.flush_cache()?;
            self.cache.clear();
        }
        Ok(())
    }

    /// Garante que o setor está no cache e devolve o conteúdo para modificação.
    fn cached_mut(&mut self, sector: u64) -> io::Result<&mut CachedSector> {
        if !self.cache.contains_key(&sector) {
            self.make_room()?;
            let mut data = Zeroizing::new(vec![0u8; self.ss() as usize]);
            self.disk_read(sector, &mut data)?;
            self.cache
                .insert(sector, CachedSector { data, dirty: false });
        }
        Ok(self.cache.get_mut(&sector).unwrap())
    }

    /// Calcula o trecho desta operação: (setor inicial, deslocamento no setor, bytes).
    fn span(&self, want: usize) -> (u64, usize, usize) {
        let ss = self.ss();
        let abs = self.data_offset + self.pos;
        let first = abs / ss;
        let skip = (abs - first * ss) as usize;
        let max_len = (CHUNK_SECTORS * ss) as usize - skip;
        let len = want.min((self.data_size - self.pos) as usize).min(max_len);
        (first, skip, len)
    }

    pub fn sync(&mut self) -> io::Result<()> {
        self.flush()?;
        self.file.sync_all()
    }
}

impl Drop for DevInner {
    fn drop(&mut self) {
        let _ = self.flush_cache();
    }
}

impl Read for DevInner {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.data_size || out.is_empty() {
            return Ok(0);
        }
        let ssz = self.ss() as usize;
        let (first, skip, len) = self.span(out.len());
        let sectors = (skip + len).div_ceil(ssz) as u64;

        if skip == 0 && len % ssz == 0 && sectors > 1 {
            // Leitura grande e alinhada: direto do disco, sobrepondo o que estiver no cache.
            let mut buf = Zeroizing::new(vec![0u8; len]);
            self.disk_read(first, &mut buf)?;
            for (&s, c) in self.cache.range(first..first + sectors) {
                let o = (s - first) as usize * ssz;
                buf[o..o + ssz].copy_from_slice(&c.data);
            }
            out[..len].copy_from_slice(&buf);
        } else {
            // Leituras pequenas (metadados do FAT): via cache.
            let mut done = 0;
            for i in 0..sectors {
                let s0 = if i == 0 { skip } else { 0 };
                let n = (ssz - s0).min(len - done);
                let c = self.cached_mut(first + i)?;
                out[done..done + n].copy_from_slice(&c.data[s0..s0 + n]);
                done += n;
            }
        }
        self.pos += len as u64;
        Ok(len)
    }
}

impl Write for DevInner {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.read_only {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "volume aberto somente leitura",
            ));
        }
        if data.is_empty() {
            return Ok(0);
        }
        if self.pos >= self.data_size {
            return Err(io::Error::new(io::ErrorKind::StorageFull, "fim do volume"));
        }
        let ssz = self.ss() as usize;
        let (first, skip, len) = self.span(data.len());
        let abs = self.data_offset + self.pos;

        // A proteção é verificada ANTES de qualquer dado entrar no cache, então
        // nenhum setor do volume oculto chega a ser gravado.
        if let Some(p) = &self.protected
            && (self.tripped || (abs < p.end && abs + len as u64 > p.start))
        {
            self.tripped = true;
            return Err(io::Error::other(Error::HiddenVolumeProtected));
        }

        let sectors = (skip + len).div_ceil(ssz) as u64;
        if skip == 0 && len % ssz == 0 && sectors > 1 {
            // Escrita grande e alinhada: vai direto para o disco; o cache é descartado
            // nesse trecho para não ficar com conteúdo antigo.
            let stale: Vec<u64> = self
                .cache
                .range(first..first + sectors)
                .map(|(&s, _)| s)
                .collect();
            for s in stale {
                self.cache.remove(&s);
            }
            let mut buf = Zeroizing::new(data[..len].to_vec());
            self.disk_write(first, &mut buf)?;
        } else {
            let mut done = 0;
            for i in 0..sectors {
                let s0 = if i == 0 { skip } else { 0 };
                let n = (ssz - s0).min(len - done);
                let s = first + i;
                if n == ssz && !self.cache.contains_key(&s) {
                    // Setor inteiro sobrescrito: não precisa ler o conteúdo antigo.
                    self.make_room()?;
                    self.cache.insert(
                        s,
                        CachedSector {
                            data: Zeroizing::new(vec![0u8; ssz]),
                            dirty: false,
                        },
                    );
                }
                let c = self.cached_mut(s)?;
                c.data[s0..s0 + n].copy_from_slice(&data[done..done + n]);
                c.dirty = true;
                done += n;
            }
        }
        self.pos += len as u64;
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_cache()?;
        self.file.flush()
    }
}

impl Seek for DevInner {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new = match pos {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::End(d) => self.data_size.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        match new {
            Some(p) => {
                self.pos = p;
                Ok(p)
            }
            None => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "posição inválida",
            )),
        }
    }
}

/// Dispositivo de blocos (Read + Write + Seek) sobre a área de dados descriptografada.
///
/// Clonar o dispositivo dá outro handle para o MESMO estado (cache, posição), o que
/// permite forçar a gravação do cache (`flush`) enquanto o sistema de arquivos FAT
/// é dono do dispositivo. Usado pela GUI, que mantém volumes abertos por muito tempo.
#[derive(Clone)]
pub struct VolumeDevice {
    inner: std::sync::Arc<std::sync::Mutex<DevInner>>,
}

impl VolumeDevice {
    fn wrap(d: DevInner) -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::Mutex::new(d)),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DevInner> {
        // Um pânico com o lock seguro não deixa o cache em estado inválido
        // (cada setor é atualizado por inteiro), então seguimos com o conteúdo.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn size(&self) -> u64 {
        self.lock().size()
    }

    pub fn protection_tripped(&self) -> bool {
        self.lock().protection_tripped()
    }

    /// Grava o cache e força a escrita no disco físico (fsync).
    pub fn sync(&self) -> io::Result<()> {
        self.lock().sync()
    }
}

impl Read for VolumeDevice {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.lock().read(out)
    }
}

impl Write for VolumeDevice {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.lock().write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.lock().flush()
    }
}

impl Seek for VolumeDevice {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.lock().seek(pos)
    }
}
