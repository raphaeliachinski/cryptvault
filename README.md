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
| — | **Destinatários**: abrir o volume com a identidade de outra pessoa, sem passar a senha, com criptografia pós-quântica (ver abaixo) |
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

O menu *Ferramentas* tem: trocar senha/keyfiles, restaurar cabeçalho, gerar keyfile,
gerenciar destinatários e criar ou recuperar identidades. Com um volume externo aberto,
o botão **Destinatários** lista, adiciona e remove quem pode abri-lo. No diálogo
*Abrir volume*, escolha **Identidade** para abrir com um arquivo `.cvid`.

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

## Destinatários: abrir sem a senha

Além da senha, o volume externo pode ser aberto por até 8 **identidades**. Cada pessoa
tem a sua, e ninguém precisa conhecer a senha do volume. Serve para compartilhar um
volume, para ter uma chave de recuperação guardada offline e para automação (um servidor
com a própria identidade, sem senha em script).

```sh
# Cada pessoa cria a própria identidade (uma vez):
$B identity-gen ana.cvid --label "Ana"        # cria ana.cvid (secreta) e ana.cvpub (pública)
$B identity-recovery-code ana.cvid            # código para imprimir e guardar

# O dono do volume adiciona a chave pública recebida:
$B recipient-add cofre.cvl ana.cvpub --label "Ana"   # mostra a impressão digital
$B recipient-list cofre.cvl
$B recipient-remove cofre.cvl 0

# A Ana abre com a identidade dela (qualquer comando aceita -i):
$B ls cofre.cvl -i ana.cvid
$B passwd cofre.cvl -i ana.cvid               # esqueceu a senha? define uma nova

$B identity-recover ana.cvid                  # recria a identidade a partir do código
$B identity-fingerprint ana.cvpub
```

- **Pós-quântico híbrido.** A chave de cada vaga é obtida com o
  [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), que combina
  **ML-KEM-768** (FIPS 203) e **X25519**: o volume continua protegido se um dos dois for
  quebrado. Isso impede o ataque de copiar o volume hoje e decifrar quando existir um
  computador quântico.
- **Confira a impressão digital** com a pessoa por outro canal (pessoalmente, por
  telefone) antes de adicionar a chave dela. É assim que se garante que a chave não foi
  trocada no caminho.
- **Remover não é revogar.** Remover impede novas aberturas com aquela identidade, mas
  quem abriu o volume antes pode ter guardado cópias dos arquivos ou das chaves.
- **Todo destinatário tem acesso total**, inclusive para gravar.
- **Só o volume externo.** Volumes ocultos não aceitam destinatários, e mexer nas vagas
  do externo não altera nenhum byte do volume oculto.
- **O volume deixa de parecer só ruído.** Com destinatários, quem inspecionar o arquivo
  consegue reconhecer que ele é um volume CryptVault; um volume oculto continua
  indetectável. Removidos todos os destinatários, o arquivo volta a parecer ruído.

O desenho completo está em [docs/proposta-chave-publica-pq.md](docs/proposta-chave-publica-pq.md).

## Formato do arquivo

```
0          cabeçalho do volume externo        (64 KiB: 512 bytes de cabeçalho,
                                               8 vagas de destinatário em 4096..20480
                                               e o diretório cifrado em 20480..21032)
64 KiB     cabeçalho do volume oculto         (ou ruído aleatório)
128 KiB    dados do externo …  [dados do oculto no fim desta área]
fim-128K   cópia do cabeçalho externo
fim-64K    cópia do cabeçalho oculto          (ou ruído)
```

O arquivo inteiro é preenchido com ruído na criação. Cada cabeçalho é
`sal(32) | nonce(24) | campos cifrados(400) | tag(16) | ruído`, sem nenhum campo legível.
Os parâmetros do Argon2 são fixos no formato, pois gravá-los revelaria que o arquivo é um volume.

Cada vaga de destinatário é `texto cifrado X-Wing(1120) | nonce(24) | campos cifrados(400) | tag(16) | ruído`,
e as vagas vazias são ruído. O diretório (nome e impressão digital de cada destinatário)
é cifrado com uma chave derivada das chaves mestras: só quem abre o volume consegue lê-lo.

A identidade (`.cvid`) guarda a semente de 32 bytes do X-Wing e o nome, cifrados com
Argon2id + XChaCha20-Poly1305. A chave pública (`.cvpub`) é um texto `cvpub1…` com checksum.

## Segurança contra computadores quânticos

Só a criptografia de **chave pública** (RSA, curvas elípticas, Diffie-Hellman) é quebrada
por um computador quântico (algoritmo de Shor), e é ela que os algoritmos "pós-quânticos"
substituem. No CryptVault, a única parte de chave pública são os **destinatários**, e ela
já é pós-quântica: X-Wing, que combina ML-KEM-768 com X25519 (ver acima).

O resto é simétrico, com chaves de 256 bits. Contra criptografia simétrica, o melhor
ataque quântico conhecido (algoritmo de Grover) apenas reduz a força pela metade, em bits:

| Componente | Algoritmo | Segurança clássica | Contra computador quântico |
|---|---|---|---|
| Dados | AES-256 / Twofish-256 / Serpent-256 (XTS) | 256 bits | ~128 bits |
| Cabeçalho | XChaCha20-Poly1305 (chave de 256 bits) | 256 bits | ~128 bits |
| Senha → chave | Argon2id (512 MiB, saída de 256 bits) | depende da senha | depende da senha |
| Destinatários | X-Wing (ML-KEM-768 + X25519) | ≥ 128 bits (seria preciso quebrar os dois) | categoria 3 do NIST: o X25519 cai, o ML-KEM-768 resiste |

128 bits continuam fora do alcance de qualquer ataque, e o NIST considera o AES-256
adequado depois dos computadores quânticos. No Argon2id, o Grover ajuda pouco, porque
cada tentativa exige centenas de MiB de memória. O ponto fraco continua sendo a **senha**:
uma senha curta é fraca com ou sem computador quântico.

Se o CryptVault passar a assinar os instaladores, o mesmo raciocínio vale: o correto
será um esquema híbrido, combinando Ed25519 com ML-DSA (FIPS 204).

## Limitações conhecidas

- **XTS não autentica os dados.** Quem tem acesso de escrita ao arquivo pode corromper
  blocos sem ser detectado. Isso também vale para o TrueCrypt e o VeraCrypt.
- **Negação plausível é frágil na prática.** Cópias antigas do arquivo, snapshots
  (Time Machine, APFS), backups na nuvem e o histórico do sistema podem revelar
  mudanças na área do volume oculto.
- **Memória.** As chaves são zeradas ao fim do uso (`zeroize`), mas o sistema operacional
  pode jogar memória para o swap. Ative swap criptografado (é o padrão no macOS).
- O FAT limita cada arquivo a 4 GiB.
- **Destinatários dependem de bibliotecas novas.** `x-wing` 0.1 e `ml-kem` 0.3
  (RustCrypto) ainda não chegaram à versão 1.0, e o X-Wing ainda é um rascunho na IETF.
- Na interface gráfica, o egui pode guardar cópias internas do texto digitado. Os campos
  de senha são apagados após o uso, mas não dá para garantir que nenhuma cópia fique na memória.

## Estrutura

```
src/        biblioteca (crypto, kdf, header, volume, fsops, identity, keyslot) + CLI (main.rs)
gui/        interface gráfica (cryptvault-gui)
tests/      testes de ponta a ponta da biblioteca (volume.rs, recipients.rs)
docs/       propostas de design
```

## Testes

```sh
cargo test --release
```

Os testes cobrem: o vetor IEEE 1619 do XTS-AES-256, ida e volta em todas as cascatas,
E/S aleatória desalinhada comparada a um modelo (com reabertura do volume),
volume oculto com proteção, keyfiles, troca de senha, restauração de cabeçalho
e o teste estatístico de que os cabeçalhos parecem ruído. Para os destinatários: o vetor
oficial do X-Wing, ida e volta por identidade, identidade errada, vaga adulterada ou
movida de posição, senha e vagas independentes, vagas cheias e duplicadas, restauração
pela cópia de segurança e o volume oculto intocado.
