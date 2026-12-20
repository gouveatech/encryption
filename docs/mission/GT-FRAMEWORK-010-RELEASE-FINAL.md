# GT-FRAMEWORK-010-RELEASE-FINAL — gouveatech/encryption v0.1.0

Agente: Claudinho. Data: 2026-12-20.

## Estado: APROVADO, PUBLICADO E HOMOLOGADO

Pacote cadastrado pelo proprietário no Packagist; homologação pública concluída em 20/12/2026.

## Evidências

- SHA funcional auditado (Capivara): `b4514e733860c0bf0cd26979791ccb121e2da2ac`. Após ele, só mudou documentação.
- Commit de release: `4fa56149e2ba85ec2b40e9f30ff6d4aa0fd52310` (`.gitattributes` com `export-ignore`, README, SECURITY, CHANGELOG 0.1.0).
- Tag anotada `v0.1.0` → `4fa5614` (identidade Angelo Gouvea). GitHub Release estável: https://github.com/gouveatech/encryption/releases/tag/v0.1.0
- CI do SHA de release: sucesso (PHP 8.1–8.5, Ubuntu e Windows). CI anteriores: 50640864165 e 50641294956.
- Local: `composer validate --strict`, lint (35 arquivos), PHPUnit 48 testes / 638 asserções, PHPStan máximo, `composer audit` sem advisories, demo OK, Code Audit 0 achados, git-meta sem achados.
- Dist: `git archive` não contém `tests`, `.github`, `benchmarks`, `scripts`, `docs/mission`, configs de desenvolvimento nem `composer.lock`.
- Limitações documentadas: AES-GCM (~2^32 mensagens por chave+contexto), `#[SensitiveParameter]` só no PHP 8.2+, gestão de chaves externa.

## Homologação pública (Packagist)

- `repo.packagist.org/p2/gouveatech/encryption.json`: `v0.1.0`, source e dist = `4fa56149e2ba85ec2b40e9f30ff6d4aa0fd52310`, igual ao alvo da tag.
- Consumidor isolado (scratchpad), `composer require gouveatech/encryption:^0.1.0 --prefer-dist`: instalado `v0.1.0` por ZIP dist, sem path, VCS, dev-main ou alias. `composer validate --strict` e `composer audit` sem achados (aviso só de versão do projeto-raiz do consumidor).
- Pacote instalado contém src, docs, examples, README, LICENSE etc.; sem tests, .github, benchmarks, scripts.
- Teste funcional com chaves sintéticas, 22 verificações, todas aprovadas (PHP 8.5, ext-sodium e openssl):
  XChaCha20-Poly1305 (round trip binário/Unicode, texto `gte1.`, payload vazio); AAD, tenant e finalidade incorretos recusados;
  inversão de cada um dos 100 bytes do envelope recusada, truncamento e lixo recusados; rotação (`needsRotation`, `rotate`, idempotência, chave antiga só decifra);
  chave revogada (`KeyRevokedException`), chave desconhecida (`KeyNotFoundException`); chave não serializável;
  AES-256-GCM opcional (round trip, AAD errado recusado, cifra padrão recusa GCM, aceita só com allow-list explícita);
  erro genérico ("The data could not be decrypted or authenticated."), dumps com `[REDACTED]`, nenhum byte da chave (bruto, base64, hex) em print_r/var_export.
  Autoload PSR-4 verificado pelo próprio carregamento das classes.
- Nenhum defeito encontrado; nenhuma tag movida.
