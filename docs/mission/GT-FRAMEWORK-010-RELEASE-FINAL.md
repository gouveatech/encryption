# GT-FRAMEWORK-010-RELEASE-FINAL — gouveatech/encryption v0.1.0

Agente: Claudinho. Data: 2026-12-20.

## Estado: PUBLICADO NO GITHUB, AGUARDANDO CADASTRO NO PACKAGIST

A homologação pública (instalação pelo Packagist) **ainda não foi feita**, porque o pacote não está cadastrado
(`https://repo.packagist.org/p2/gouveatech/encryption.json` retorna 404 em 20/12/2026).

## Evidências

- SHA funcional auditado (Capivara): `b4514e733860c0bf0cd26979791ccb121e2da2ac`. Após ele, só mudou documentação.
- Commit de release: `4fa56149e2ba85ec2b40e9f30ff6d4aa0fd52310` (`.gitattributes` com `export-ignore`, README, SECURITY, CHANGELOG 0.1.0).
- Tag anotada `v0.1.0` → `4fa5614` (identidade Angelo Gouvea). GitHub Release estável: https://github.com/gouveatech/encryption/releases/tag/v0.1.0
- CI do SHA de release: sucesso (PHP 8.1–8.5, Ubuntu e Windows). CI anteriores: 50640864165 e 50641294956.
- Local: `composer validate --strict`, lint (35 arquivos), PHPUnit 48 testes / 638 asserções, PHPStan máximo, `composer audit` sem advisories, demo OK, Code Audit 0 achados, git-meta sem achados.
- Dist: `git archive` não contém `tests`, `.github`, `benchmarks`, `scripts`, `docs/mission`, configs de desenvolvimento nem `composer.lock`.
- Limitações documentadas: AES-GCM (~2^32 mensagens por chave+contexto), `#[SensitiveParameter]` só no PHP 8.2+, gestão de chaves externa.

## Ação do proprietário

1. Abrir https://packagist.org/packages/submit
2. Informar `https://github.com/gouveatech/encryption` e enviar.
3. Manter o webhook do GitHub ativo.

Depois disso, a homologação pública (`composer require gouveatech/encryption:^0.1.0`, dist ZIP, refs = tag) será executada.
