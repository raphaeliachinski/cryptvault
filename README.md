# CryptVault

Volumes criptografados no estilo TrueCrypt, em Rust, para macOS, Windows e Linux.

> **Estado: v0.1, sem auditoria independente.** Os primitivos criptográficos vêm de
> bibliotecas consolidadas (RustCrypto), mas a combinação deles e o formato do volume
> são novos. Não guarde aqui a única cópia de dados importantes até o projeto
> amadurecer. Para isso, hoje, use o VeraCrypt.

## Funcionalidades

| TrueCrypt | CryptVault |
|---|---|
| Volume em arquivo | ✅ sistema de arquivos FAT dentro do volume |
| AES, Twofish, Serpent e cascatas, em XTS | ✅ qualquer combinação de 1 a 3 cifras (padrão: AES-Twofish-Serpent) |
| PBKDF2 (RIPEMD-160/SHA-512/Whirlpool) | **Argon2id** com 512 MiB e 4 passagens (resistente a GPU/ASIC) |
| Cabeçalho verificado por "TRUE" + CRC32 | Cabeçalho autenticado (**XChaCha20-Poly1305**) |
| Volume oculto (negação plausível) | ✅ |
| Proteção do volume oculto | ✅ `--protect-hidden` |
| Keyfiles | ✅ conteúdo inteiro do arquivo (SHA-512), ordem indiferente |
| Cópia de segurança do cabeçalho | ✅ `--backup-header` e `restore-header` |
| Interface gráfica | ✅ macOS, Windows e Linux (egui) |
| Montar como unidade de disco | ⏳ próxima etapa (macFUSE, WinFsp e FUSE) |
| Partição/disco inteiro e disco do sistema | ❌ fora do escopo |

## Pré-requisitos

- Rust (a versão está fixada em `rust-toolchain.toml`; o `rustup` instala sozinho).
  No macOS: `brew install rustup && rustup default stable`.
- Linux, apenas para a interface gráfica: as bibliotecas de janela do sistema
  (X11 ou Wayland e `libxkbcommon`). Os seletores de arquivo usam o XDG Desktop Portal.

## Interface gráfica

```sh
cargo run --release -p cryptvault-gui
```

Ou compile uma vez e execute o binário gerado:

```sh
cargo build --release -p cryptvault-gui
./target/release/cryptvault-gui          # Windows: target\release\cryptvault-gui.exe
```

Na janela:

1. **Criar volume…**: escolha o arquivo, o tamanho, a cifra, a senha e os keyfiles,
   e opcionalmente um volume oculto.
2. **Abrir volume…**: informe a senha (e os keyfiles). Também dá para arrastar o
   arquivo do volume para a janela. Em *Opções* ficam: somente leitura, cabeçalho de
   backup e proteção do volume oculto.
3. Com o volume aberto, adicione arquivos e pastas (botões ou arrastando para a janela),
   extraia, renomeie, crie pastas e exclua.
4. **Fechar volume** grava tudo, desmonta e apaga as chaves da memória.

O menu *Ferramentas* tem: trocar senha/keyfiles, restaurar cabeçalho e gerar keyfile.

## Linha de comando

```sh
cargo build --release
B=target/release/cryptvault

$B keyfile-gen minha.chave                       # opcional
$B create cofre.cvl -s 1G -k minha.chave         # pede a senha duas vezes
$B create cofre.cvl -s 1G --hidden-size 300M     # externo + oculto

$B put cofre.cvl ~/Documentos/contratos --to /trabalho
$B ls cofre.cvl /trabalho
$B get cofre.cvl /trabalho/contratos ~/Desktop
$B rm cofre.cvl /trabalho/velho.txt
$B info cofre.cvl
$B passwd cofre.cvl                              # troca a senha sem recriptografar os dados

# Gravar no volume EXTERNO quando existe um oculto:
$B put cofre.cvl isca.pdf --protect-hidden       # pede também a senha do oculto
```

A senha do volume externo abre o externo e a senha do oculto abre o oculto. Sem a senha,
não há como provar que o volume oculto existe.

## Formato do arquivo

```
0          cabeçalho do volume externo        (64 KiB, só 512 bytes usados)
64 KiB     cabeçalho do volume oculto         (ou ruído aleatório)
128 KiB    dados do externo …  [dados do oculto no fim desta área]
fim-128K   cópia do cabeçalho externo
fim-64K    cópia do cabeçalho oculto          (ou ruído)
```

O arquivo inteiro é preenchido com ruído na criação. Cada cabeçalho é
`sal(32) | nonce(24) | campos cifrados(400) | tag(16) | ruído`, sem nenhum campo legível.
Os parâmetros do Argon2 são fixos no formato, pois gravá-los revelaria que o arquivo é um volume.

## Segurança contra computadores quânticos

O CryptVault **não usa criptografia de chave pública** (RSA, curvas elípticas,
Diffie-Hellman). Só esse tipo de criptografia é quebrado por um computador quântico
(algoritmo de Shor), e é ele que os algoritmos "pós-quânticos" substituem.

Tudo aqui é simétrico, com chaves de 256 bits. Contra criptografia simétrica, o melhor
ataque quântico conhecido (algoritmo de Grover) apenas reduz a força pela metade, em bits:

| Componente | Algoritmo | Segurança clássica | Contra computador quântico |
|---|---|---|---|
| Dados | AES-256 / Twofish-256 / Serpent-256 (XTS) | 256 bits | ~128 bits |
| Cabeçalho | XChaCha20-Poly1305 (chave de 256 bits) | 256 bits | ~128 bits |
| Senha → chave | Argon2id (512 MiB, saída de 256 bits) | depende da senha | depende da senha |

128 bits continuam fora do alcance de qualquer ataque, e o NIST considera o AES-256
adequado depois dos computadores quânticos. No Argon2id, o Grover ajuda pouco, porque
cada tentativa exige centenas de MiB de memória. O ponto fraco continua sendo a **senha**:
uma senha curta é fraca com ou sem computador quântico.

Por isso não há algoritmos pós-quânticos (ML-KEM, ML-DSA) no projeto: eles não
acrescentariam segurança. Isso mudaria se o CryptVault ganhasse alguma função de chave
pública, como abrir um volume com a chave de outra pessoa ou assinar os instaladores.
Nesse caso, o correto seria um esquema híbrido, combinando X25519 com ML-KEM-768
(FIPS 203) e Ed25519 com ML-DSA (FIPS 204).

## Limitações conhecidas

- **XTS não autentica os dados.** Quem tem acesso de escrita ao arquivo pode corromper
  blocos sem ser detectado. Isso também vale para o TrueCrypt e o VeraCrypt.
- **Negação plausível é frágil na prática.** Cópias antigas do arquivo, snapshots
  (Time Machine, APFS), backups na nuvem e o histórico do sistema podem revelar
  mudanças na área do volume oculto.
- **Memória.** As chaves são zeradas ao fim do uso (`zeroize`), mas o sistema operacional
  pode jogar memória para o swap. Ative swap criptografado (é o padrão no macOS).
- O FAT limita cada arquivo a 4 GiB.
- Na interface gráfica, o egui pode guardar cópias internas do texto digitado. Os campos
  de senha são apagados após o uso, mas não dá para garantir que nenhuma cópia fique na memória.

## Estrutura

```
src/        biblioteca (crypto, kdf, header, volume, fsops) + CLI (main.rs)
gui/        interface gráfica (cryptvault-gui)
tests/      testes de ponta a ponta da biblioteca
```

## Testes

```sh
cargo test --release
```

Os testes cobrem: o vetor IEEE 1619 do XTS-AES-256, ida e volta em todas as cascatas,
E/S aleatória desalinhada comparada a um modelo (com reabertura do volume),
volume oculto com proteção, keyfiles, troca de senha, restauração de cabeçalho
e o teste estatístico de que os cabeçalhos parecem ruído.
