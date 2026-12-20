---
name: gerar-instaladores
description: Gera os instaladores do CryptVault (GUI + CLI) com o cargo-packager — .dmg/.app no macOS, .exe (NSIS)/.msi no Windows, .deb/.AppImage no Linux — sem assinatura de código, e confere o resultado. Use sempre que o usuário pedir para gerar, empacotar, buildar ou testar instalador, dmg, msi, exe de instalação, deb, AppImage, pacote do app, "versão para instalar" ou release do CryptVault, mesmo que não diga "instalador" nem "cargo-packager".
---

# Gerar instaladores do CryptVault

O CryptVault é um workspace Rust: a raiz contém a biblioteca + CLI (`cryptvault`) e
`gui/` contém a interface gráfica (`cryptvault-gui`). Os instaladores são gerados pelo
**cargo-packager**, configurado em `gui/Cargo.toml` na seção `[package.metadata.packager]`
— um único instalador leva os dois binários (a GUI é o principal; a CLI vai junto).

Cada instalador **só pode ser gerado no próprio sistema operacional** (o `.dmg` precisa
de macOS, o `.msi`/`.exe` precisa de Windows etc.). Para gerar os três de uma vez, o
caminho é o workflow de release no GitHub Actions (ver "Release multiplataforma").

## Passo a passo (sistema atual)

1. **Pré-requisitos.** Confira que `cargo` e `cargo packager` existem:
   ```sh
   cargo --version && cargo packager --version
   ```
   Se faltar o packager: `cargo install cargo-packager --locked` (leva alguns minutos).
   No macOS com rustup via Homebrew, o PATH precisa de
   `/opt/homebrew/opt/rustup/bin` e `~/.cargo/bin`.

2. **Escolha o formato** conforme o sistema:

   | Sistema | Formatos (`-f`) | Saída |
   |---|---|---|
   | macOS | `dmg` (inclui o `.app`) | `dist/CryptVault_<versão>_<arch>.dmg` |
   | Windows | `nsis` (.exe) e/ou `wix` (.msi) | `dist/*.exe`, `dist/*.msi` |
   | Linux | `deb`, `appimage` | `dist/*.deb`, `dist/*.AppImage` |

3. **Gere**, a partir da raiz do repositório, salvando o log:
   ```sh
   cargo packager -p cryptvault-gui --release -f dmg > dist-pack.log 2>&1; echo "exit=$?"
   grep -E "ERROR|Finished packaging" dist-pack.log
   ```
   O `before-packaging-command` já compila o workspace inteiro em release, então não
   é preciso compilar antes. A primeira vez demora (LTO + egui); as seguintes são rápidas.

   Não confie só no código de saída: o packager pode imprimir `ERROR` e parar depois de
   criar o `.app`, sem gerar o `.dmg` — e se a saída passar por um pipe (`| tail`), o
   código de saída é o do último comando. O sucesso é a linha `Finished packaging` com
   o caminho do instalador. Apague `dist-pack.log` ao final.

4. **Confira o resultado** antes de dizer que terminou — um instalador que "foi gerado"
   mas não contém os binários ou não abre é o erro mais comum:
   - o arquivo existe em `dist/` e tem tamanho plausível (o `.dmg` da v0.1.0 tem ~5 MB);
   - **macOS:** monte o dmg e verifique o conteúdo, depois desmonte:
     ```sh
     hdiutil attach -nobrowse -readonly dist/CryptVault_*.dmg
     ls "/Volumes/CryptVault/CryptVault.app/Contents/MacOS/"   # deve listar cryptvault-gui e cryptvault
     "/Volumes/CryptVault/CryptVault.app/Contents/MacOS/cryptvault" --version
     file "/Volumes/CryptVault/CryptVault.app/Contents/MacOS/cryptvault-gui"  # arquitetura
     hdiutil detach "/Volumes/CryptVault"
     ```
     (o nome do volume montado pode variar — use o que o `hdiutil attach` imprimir);
   - **Linux:** `dpkg-deb -c dist/*.deb` deve listar os dois binários;
   - **Windows:** o instalador NSIS/MSI deve existir; teste instalando numa VM se possível.
   - No workflow, o passo "Confere os arquivos" já checa os dois instaladores de cada
     sistema e os binários dentro do `.deb`.

5. **Informe ao usuário** o caminho completo do instalador, o tamanho, a versão e o
   aviso sobre assinatura (abaixo).

## Sem assinatura de código

Os instaladores **não são assinados** (decisão do projeto: assinatura custa US$ 99/ano
na Apple e um certificado de code signing no Windows). Consequências que devem ser
explicadas ao usuário sempre que entregar um instalador:

- **macOS:** na primeira abertura o Gatekeeper bloqueia o app ("não pode ser aberto
  porque a Apple não pode verificá-lo"). Para liberar: *Ajustes do Sistema →
  Privacidade e Segurança → Abrir Mesmo Assim*. Quem preferir o terminal pode remover
  a quarentena: `xattr -dr com.apple.quarantine /Applications/CryptVault.app`.
- **Windows:** o SmartScreen mostra "O Windows protegeu o computador" →
  *Mais informações → Executar assim mesmo*.
- **Linux:** sem aviso; o AppImage precisa de `chmod +x`.

Não tente contornar o Gatekeeper/SmartScreen por outros meios nem sugerir desativá-los
globalmente — isso enfraquece a segurança do computador do usuário.

## Arquitetura (macOS)

O `.dmg` sai para a arquitetura da máquina que gerou: num Mac Apple Silicon é **arm64**
e não roda em Macs Intel (`x86_64`), e vice-versa. Diga isso ao entregar. Para cobrir
os dois, gere também com `--target x86_64-apple-darwin` (após
`rustup target add x86_64-apple-darwin`) ou monte um binário universal com `lipo`.

## Versão

A versão do instalador vem de `version` em `gui/Cargo.toml`. Para uma nova release,
atualize a versão **nos dois** `Cargo.toml` (raiz e `gui/`) para que a CLI e a GUI
mostrem o mesmo número.

## Release multiplataforma

O workflow `.github/workflows/instaladores.yml` gera **Windows** (`.exe` NSIS e `.msi`)
e **Linux** (`.deb` e `.AppImage`) no GitHub Actions. O `.dmg` continua sendo gerado à
mão, no Mac, com os passos acima.

- **Pull request** que mexe no empacotamento (`Cargo.toml`, `Cargo.lock`,
  `gui/Cargo.toml`, `gui/icons/` ou o próprio workflow): só gera, e os instaladores ficam
  como artefatos da execução, para testar.
- **Tag `v*`**: gera e anexa à release da tag. Se a release ainda não existir, cria um
  **rascunho** (não publicado), para alguém escrever as notas e anexar o `.dmg`.
- **Manual**: `gh workflow run instaladores.yml -f tag=v0.2.0` gera a partir da `main`
  e anexa à release informada. Sem `tag`, só gera os artefatos.

O workflow falha se a versão de `gui/Cargo.toml` não for a da tag, para não anexar
binários de outra versão. Anexar a uma release publicada é uma ação pública: confirme
com o usuário antes de criar a tag ou disparar com `tag`.

Ordem sugerida para uma versão nova: mude a versão nos dois `Cargo.toml` → gere o `.dmg`
no Mac → `gh release create vX.Y.Z <dmg> --prerelease --notes-file …` (isso cria a tag e
dispara o workflow, que anexa os instaladores de Windows e Linux na mesma release) →
acompanhe com `gh run watch`.

Para conferir os artefatos de uma execução: `gh run download <id> -D <pasta>`.

## Problemas comuns

- **`dist/` aparece no `git status`:** não deve — `/dist` está no `.gitignore`. Nunca
  faça commit dos instaladores; eles vão para as Releases.
- **`ERROR No matching IconType`:** um PNG de `icons` não corresponde a nenhum tamanho
  do formato `.icns`. O de 1024 px precisa se chamar `512x512@2x.png` (o `@2x` marca
  Retina); um `1024x1024.png` comum causa esse erro.
- **Regerar o ícone:** os PNGs ficam em `gui/icons/` e saem de `gui/icons/icon.svg`:
  ```sh
  for s in 32 128 256 512; do rsvg-convert -w $s -h $s gui/icons/icon.svg -o gui/icons/${s}x${s}.png; done
  rsvg-convert -w 1024 -h 1024 gui/icons/icon.svg -o gui/icons/512x512@2x.png
  ```
  O PNG de 256 px também é embutido na janela da GUI (`gui/src/main.rs`).
- **Erro de formato não suportado:** o formato pedido não é do sistema atual (ex.: `-f
  dmg` no Linux). Use o workflow de release.
- **Ícone do Windows:** `gui/icons/icon.ico` (PNGs de 16, 32, 48 e 256 px) é usado pelo
  `.msi` e pelo instalador NSIS. Ao mudar o `icon.svg`, gere o `.ico` de novo.
