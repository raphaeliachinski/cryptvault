# Proposta: abrir volumes com chave pública pós-quântica

**Estado:** fase 1 implementada (biblioteca, CLI e GUI). A fase 2 continua em aberto.
As diferenças entre o desenho original e a implementação estão em
[Decisões da implementação](#decisões-da-implementação-fase-1), no fim do documento.

## Resumo

Hoje um volume do CryptVault só abre com senha e keyfiles. A proposta acrescenta
**slots de destinatário**: o volume passa a poder ser aberto também com uma
**identidade** (par de chaves) de uma ou mais pessoas, sem que ninguém precise
conhecer a senha.

A criptografia de chave pública usada é **híbrida e pós-quântica**: o KEM X-Wing,
que combina **ML-KEM-768** (FIPS 203) com **X25519**. O volume continua seguro se
*um* dos dois for quebrado, seja por um computador quântico, seja por uma falha
ainda desconhecida no ML-KEM, que é recente.

A abertura por senha não muda, e os volumes existentes continuam abrindo sem conversão.

## Por que

O VeraCrypt não tem nenhuma criptografia de chave pública, então isso seria um
diferencial real. Casos de uso:

1. **Compartilhar um volume** com outra pessoa sem passar a senha. Cada um usa a própria
   identidade, e um acesso pode ser removido sem trocar a senha de todos.
2. **Chave de recuperação.** Uma identidade guardada offline (impressa como palavras, ou
   num pendrive no cofre) abre o volume se a senha for esquecida.
3. **Automação.** Um servidor de backup abre o volume com a própria identidade, sem senha
   em variável de ambiente ou em script.

### Por que pós-quântica, se os dados já são resistentes

Os dados e a senha já resistem a computadores quânticos (ver README). Mas, ao introduzir
chave pública, se ela fosse **só X25519**, um adversário poderia copiar o volume hoje e,
quando existir um computador quântico, aplicar o algoritmo de Shor ao slot para obter as
chaves mestras. Isso é o ataque "*guardar agora, decifrar depois*". Usar ML-KEM no
híbrido elimina esse risco desde o primeiro dia.

## O que fica fora

- **Assinatura** de volumes ou de instaladores (ML-DSA): é outra proposta.
- **Tokens de hardware** (YubiKey etc.): hoje eles não fazem ML-KEM. Fica para depois.
- **Revogação retroativa:** remover um destinatário impede novas aberturas pelo slot,
  mas não protege contra quem já abriu o volume antes e guardou as chaves mestras. Para
  isso seria preciso recriptografar os dados (ver "Limitações").

## Modelo de ameaça

| Adversário | Proteção pretendida |
|---|---|
| Tem uma cópia do volume e um computador quântico no futuro | Não obtém as chaves mestras por nenhum slot (híbrido ML-KEM + X25519) |
| Tem uma cópia do volume e conhece as chaves **públicas** dos destinatários | Não abre o volume e não confirma quais pessoas são destinatárias. Isso depende de o KEM ser *anônimo* (o texto cifrado não revelar para qual chave pública foi gerado), propriedade que a literatura atribui ao ML-KEM e ao X25519 efêmero. Precisa ser confirmada para a combinação X-Wing antes de prometermos isso. |
| Altera bytes de um slot | A abertura falha de forma detectável (AEAD); os outros slots e a senha continuam funcionando |
| Coage o usuário a revelar a senha do volume externo | O volume oculto continua indetectável (ver "Negação plausível") |
| Rouba o arquivo de identidade | Precisa ainda da frase-senha da identidade (Argon2id) |

## Visão geral

```
identidade (arquivo secreto, protegido por frase-senha)
    │  semente X-Wing (32 bytes)
    ▼
chave pública do destinatário  ──►  compartilhada livremente (arquivo .cvpub)

volume
 ├─ cabeçalho por senha      (como hoje)          ─┐
 ├─ slot 0: X-Wing(pk_ana)   → mesmas chaves mestras ├─ qualquer um deles abre o volume
 ├─ slot 1: X-Wing(pk_backup)→ mesmas chaves mestras ┘
 └─ slots 2..7: ruído aleatório
```

Cada slot guarda o **mesmo conteúdo do cabeçalho** (cifras, layout e chaves mestras),
cifrado com uma chave obtida por encapsulamento para a chave pública do destinatário.
Como as chaves mestras não mudam, trocar a senha não afeta os slots, e vice-versa.

## Criptografia

### KEM: X-Wing

O X-Wing (rascunho `draft-connolly-cfrg-xwing-kem`) é um KEM híbrido já especificado:
ML-KEM-768 + X25519, com as saídas combinadas por SHA3-256, incluindo o texto cifrado e a
chave pública X25519 na combinação. Usar um combinador especificado e analisado é mais
seguro do que inventar o nosso.

| Item | Tamanho |
|---|---|
| Chave secreta (semente) | 32 bytes |
| Chave pública | 1216 bytes (ML-KEM-768 1184 + X25519 32) |
| Texto cifrado | 1120 bytes (ML-KEM-768 1088 + X25519 32) |
| Segredo compartilhado | 32 bytes |

### Do segredo compartilhado ao slot

```
ss                 = X-Wing.Decaps(sk, ct)
chave_do_slot      = HKDF-SHA-256(ikm = ss, salt = ct,
                                  info = "cryptvault-keyslot-v1" || tipo_do_cabeçalho || índice_do_slot)
corpo_do_cabeçalho = XChaCha20-Poly1305.Open(chave_do_slot, nonce, corpo_cifrado,
                                             aad = "cryptvault-keyslot-v1" || tipo_do_cabeçalho || índice_do_slot)
```

O `info` e o `aad` vinculam o slot à sua posição e ao tipo de cabeçalho (externo ou
oculto), para impedir que um slot seja copiado para outra posição e aceito ali. O corpo é o mesmo de 400 bytes do cabeçalho por senha (`src/header.rs`).

## Formato em disco

Cada slot de cabeçalho tem 64 KiB, dos quais o cabeçalho por senha usa só os primeiros
512 bytes; o resto é ruído. Os slots de destinatário ocupam parte desse espaço, **sem
alterar nenhum byte usado pelo formato atual**:

```
slot de cabeçalho (64 KiB)
  0      .. 512      cabeçalho por senha (inalterado)
  512    .. 4096     ruído (reservado)
  4096   .. 20480    8 slots de destinatário × 2048 bytes
  20480  .. 65536    ruído (reservado)
```

Cada slot de destinatário (2048 bytes):

```
  0    .. 1120   texto cifrado X-Wing (fase 1; muda na fase 2, ver abaixo)
  1120 .. 1144   nonce XChaCha20 (24)
  1144 .. 1544   corpo do cabeçalho cifrado (400)
  1544 .. 1560   tag Poly1305 (16)
  1560 .. 2048   ruído
```

- **Abertura por identidade:** tenta os 8 slots, sem Argon2, só com a decapsulação X-Wing.
  O custo é de milissegundos.
- **Cópias de segurança:** os slots também são gravados nas cópias de cabeçalho do fim
  do arquivo, e o `restore-header` passa a restaurá-los.
- **Compatibilidade:** volumes atuais têm ruído nessas posições, então a abertura por
  identidade simplesmente não encontra slots. Não é preciso mudar a versão do formato.

## Negação plausível: o ponto delicado

Hoje, cada byte do arquivo é indistinguível de ruído. Os textos cifrados do X-Wing
**não são**: a parte ML-KEM é feita de coeficientes comprimidos com uma distribuição
reconhecível, e a chave X25519 efêmera também tem estrutura. Quem olhar os bytes 4096 a
20480 de um slot de cabeçalho com slots ocupados consegue dizer, com estatística simples,
que ali há slots, e portanto que o arquivo é um volume CryptVault.

Isso afeta pouco o volume **externo**: sob coação, o usuário já revela que existe um
volume externo. Para o volume **oculto** seria fatal: slots com estrutura no cabeçalho
oculto provariam que ele existe.

Proposta em duas fases:

**Fase 1: slots só no volume externo.**
- `recipient-add` recusa adicionar slots a um volume oculto.
- O volume externo com slots deixa de parecer só ruído; a interface avisa sobre isso ao
  adicionar o primeiro destinatário.
- O volume oculto, se existir, continua indetectável, porque o cabeçalho oculto não muda.

**Fase 2: codificação uniforme, com slots também no volume oculto.**
- Codifica a chave X25519 efêmera com **Elligator 2** e o texto cifrado ML-KEM com
  **Kemeleon** (rascunho na IRTF/CFRG), para que o slot inteiro vire bytes uniformes.
- Requisitos: acesso às partes internas do X-Wing (para gerar uma chave efêmera
  representável e codificar cada metade) e uma implementação madura do Kemeleon. A
  biblioteca `kemeleon` existe, mas está em versão candidata e é de terceiros.
- Só entra com testes estatísticos que comparem slots ocupados e vazios.

## Identidades

```sh
cryptvault identity-gen ana.cvid             # cria a identidade; pede uma frase-senha
cryptvault identity-pub ana.cvid > ana.cvpub # exporta a chave pública
cryptvault identity-fingerprint ana.cvpub    # impressão digital para conferir por outro canal
```

- **Arquivo de identidade (`.cvid`):** a semente X-Wing de 32 bytes, cifrada com
  Argon2id + XChaCha20-Poly1305 (o mesmo esquema do cabeçalho), mais um rótulo.
- **Chave pública (`.cvpub`):** texto com prefixo e versão (ex.: `cvpub1…`) e checksum,
  para detectar cópia truncada.
- **Impressão digital:** SHA-256 da chave pública, exibida curta, para o dono do volume
  confirmar com o destinatário (por telefone, pessoalmente) que a chave não foi trocada no
  caminho. Sem essa conferência, quem intercepta o `.cvpub` pode substituí-lo pelo próprio.
- **Chave de recuperação:** a semente de 32 bytes pode ser exibida como 24 palavras para
  impressão, e reconstruída a partir delas.

## Interface

CLI:

```sh
cryptvault recipient-add cofre.cvl ana.cvpub --label "Ana"   # abre por senha e grava um slot
cryptvault recipient-list cofre.cvl                          # slots ocupados e rótulos
cryptvault recipient-remove cofre.cvl 1                      # sobrescreve o slot 1 com ruído
cryptvault ls cofre.cvl --identity ana.cvid                  # abre por identidade
```

O rótulo ("Ana") fica **dentro** da parte cifrada do slot: só quem abre o volume o vê.
O volume não guarda a chave pública nem a impressão digital do destinatário em claro,
para não revelar quem tem acesso.

GUI:
- No diálogo "Abrir volume", a opção **"Abrir com identidade…"**.
- Com o volume aberto, um painel **"Destinatários"** para listar, adicionar e remover.
- Em "Ferramentas": gerar identidade, exportar chave pública e mostrar impressão digital.

## Limitações

- **Remover um destinatário não é revogar.** Quem já abriu o volume pode ter guardado as
  chaves mestras ou uma cópia descriptografada. Revogar de verdade exige recriptografar
  os dados com chaves novas (um futuro comando `reencrypt`). A interface deve dizer isso
  ao remover um slot.
- **Todo destinatário tem acesso total**, inclusive para gravar. Não há permissão só de
  leitura: o XTS não permite separar quem lê de quem escreve.
- **Maturidade das bibliotecas:** `ml-kem` 0.3.x e `x-wing` 0.1.x (RustCrypto) ainda não
  chegaram à 1.0, e o X-Wing é um rascunho. Se o rascunho mudar, volumes com slots da
  versão antiga precisam continuar abrindo, então o código terá de tentar as duas variantes.

## Bibliotecas

| Biblioteca | Versão | Mantenedor | Uso |
|---|---|---|---|
| `x-wing` | 0.1.1 (rascunho 06) | RustCrypto | KEM híbrido |
| `ml-kem` | 0.3.8 | RustCrypto | Usada pelo `x-wing` |
| `hkdf` + `sha2` | — | RustCrypto | Derivar a chave do slot |
| `chacha20poly1305`, `argon2` | já usadas | RustCrypto | Slot e arquivo de identidade |
| `kemeleon` | 0.1.0-rc.1 | terceiros | Só na fase 2, se amadurecer |

## Testes

- Vetores de teste oficiais do rascunho do X-Wing.
- Ida e volta: adicionar destinatário → abrir por identidade → conferir que os dados
  batem com a abertura por senha.
- Identidade errada, slot adulterado e slot copiado para outra posição: todos devem falhar.
- Abrir por senha continua igual com 0 e com 8 slots ocupados; volumes v0.1 sem slots
  continuam abrindo.
- `passwd` não afeta os slots, e `recipient-remove` não afeta a senha.
- O volume oculto nunca recebe slot na fase 1, e o cabeçalho oculto não muda em nenhum
  byte ao mexer nos slots do externo.
- *Fuzzing* da leitura de slots e do formato `.cvpub`.
- Fase 2: testes estatísticos de uniformidade dos slots.

## Plano

1. **Fase 1a, biblioteca:** identidades, slots no cabeçalho externo, abertura por
   identidade e testes.
2. **Fase 1b, CLI e GUI:** os comandos e as telas descritos acima, e documentação.
3. **Fase 2:** codificação uniforme (Elligator 2 + Kemeleon) e slots no volume oculto,
   quando houver uma implementação madura do Kemeleon.

## Questões em aberto

1. **8 slots bastam?** Mais slots custam espaço (2 KiB cada) e tempo de tentativa, ainda
   pequenos. 8 cobre os casos de uso acima.
2. **Formato do `.cvpub`:** texto próprio com checksum ou Bech32 (como o `age`)? O Bech32
   é mais robusto para copiar e colar, mas a chave pública tem 1216 bytes e vira um
   texto longo de qualquer forma.
3. **Esperar a fase 2 antes de lançar?** Lançar a fase 1 dá o recurso antes, ao custo de o
   volume externo com destinatários ser reconhecível como CryptVault.

## Decisões da implementação (fase 1)

O que mudou ou foi decidido ao implementar:

1. **Questões em aberto.** Ficaram **8 vagas**. A fase 1 foi lançada sem esperar a fase 2,
   com o aviso de que o volume externo com destinatários fica reconhecível.
2. **Diretório de destinatários.** O rótulo não fica dentro de cada vaga, e sim num
   **diretório** separado (bytes 20480..21032 do slot de cabeçalho), com o rótulo e a
   impressão digital de cada vaga. Ele é cifrado com XChaCha20-Poly1305, com uma chave
   derivada das chaves mestras por HKDF. Assim, quem abre o volume **pela senha** também
   consegue listar os destinatários (dentro de cada vaga, só o próprio destinatário veria o
   rótulo). De fora, o diretório parece ruído. O diretório também diz quais vagas estão
   livres; se ele estiver danificado nas duas cópias, o volume é tratado como sem
   destinatários.
3. **Vínculo ao volume.** A vaga é vinculada à posição e ao tipo de cabeçalho, mas não ao
   arquivo: não existe, antes de abrir o volume, nenhum identificador estável dele (tudo é
   ruído por desenho). Copiar a área de cabeçalho de um volume para outro arquivo equivale
   a copiar o cabeçalho por senha, o que já era possível: abre-se o volume de origem por
   cima dos dados do destino, que viram lixo. Isso não revela nada do volume de destino.
4. **Código de recuperação.** Em vez de 24 palavras, a semente vai em **Base32 com
   checksum**, em 11 grupos de 5 caracteres (`XXXXX-XXXXX-…`). Não depende de uma lista de
   palavras e detecta erros de digitação.
5. **Formato do `.cvpub`.** `cvpub1` + Base64 URL-safe de (chave pública || 4 bytes de
   SHA-256), cerca de 1630 caracteres. Bech32 foi descartado: não ajudaria num texto
   desse tamanho.
6. **Restaurar cabeçalho.** `restore-header` agora copia os bytes da cópia de segurança
   para o cabeçalho principal (cabeçalho por senha, vagas e diretório) em vez de selar o
   cabeçalho de novo. Assim também funciona para quem abre por identidade.
7. **Recuperação de senha.** Quem abre por identidade pode definir uma nova senha
   (`passwd -i`). É o uso de "chave de recuperação" da proposta.
8. **Comandos da CLI**, além dos previstos: `identity-recovery-code` e `identity-recover`.
   O `identity-gen` grava o `.cvpub` ao lado do `.cvid`. Qualquer comando que abre o volume
   aceita `-i/--identity`.
9. **GUI.** O diálogo de abrir (e os de trocar senha e restaurar cabeçalho) tem a opção
   "Identidade"; o volume aberto mostra o botão **Destinatários**; o menu Ferramentas cria,
   mostra o código de recuperação e recupera identidades.
10. **Vetor de teste.** O vetor 1 do rascunho 06 do X-Wing está em
    `tests/data/xwing-draft06-vetor1.txt`, e o teste confere que a semente gera a chave
    pública e o segredo compartilhado esperados.
