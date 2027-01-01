# Guia de manutenção — Auth Service Go

## Escopo confirmado

Biblioteca educacional de JWT HS256, claims e autorização por função. Não equivale a uma solução completa de identidade.

## Arquivos principais

`main.go`, `authorization.go`, `middleware.go`, `http_authorization.go` e `*_test.go`.

## Validar uma alteração

No diretório raiz, usar os comandos adequados ao ambiente:

```sh
go run . --demo
go run . --help
go test -race ./...
go vet ./...
go build ./...
python3 scripts/test_candidate.py
```

A verificação do candidato interno testa a criação exclusiva e permissões
POSIX privadas, recusa de fontes ligadas e preservação dos bytes da
origem fictícia, limite exato de 2 MiB, edição de mesmo tamanho e substituição durante a leitura, e tentativa de limpeza de ZIP incompleto. A extração limpa contém a suíte Go e os scripts de
empacotamento; reconstruir o ZIP deve gerar exatamente os mesmos bytes.
Todos os testes Go são repetidos na extração com o módulo offline. A demonstração CLI deve mostrar 401 (sem credencial), 403 (papel user) e 204 (papel admin), sem credenciais na saída; argumentos desconhecidos retornam 2.

Registrar o resultado dos testes no PR e conferir se a execução do GitHub Actions corresponde ao commit revisado. Não presumir que a interface ou o serviço é de produção apenas porque o build passou.

## Revisão de casos críticos

Testar representação Base64URL não canônica e quebras de linha no JWT, algoritmo inválido, assinatura alterada, segredo fraco, clock skew, expiração, audience/issuer, papéis e múltiplos cabeçalhos Authorization. Validar que um identificador UTF-8 inválido ou um surrogate JSON sem par não é silenciosamente substituído; preservar acentos, pares Unicode válidos e o caractere de substituição literal quando ele já pertence ao identificador. Verificar recusa de controles de apresentação e identificadores compostos apenas por marcas ou caracteres de junção em emissão, verificação assinada, claims em memória, Bearer e middleware; os três primeiros caminhos compartilham a política. O middleware deve retornar 401 sem chamar o handler ou revelar o sujeito. Confirmar round-trip de escrita RTL, acentos e emoji com ZWJ, e que a emissão recusa controles antes de ajustar espaços.

## Limites e próxima entrega

Nunca inserir segredo real em exemplos. Para produção: rotação de chaves, refresh seguro, persistência de usuários e auditoria de autenticação.

### Checklist para PR

- [ ] A mudança está associada a um comportamento identificável.
- [ ] Foram documentados os casos novos e os limites encontrados.
- [ ] Há teste automatizado quando o módulo comporta execução reproduzível.
- [ ] Exemplos não contêm credenciais ou dados reais.
- [ ] A branch pode ser revisada antes de qualquer merge na principal.

Verificar também que `VerifiedClaim` retorna claim vazia e falso após a expiração (inclusive no limite e com data zero), mesmo em contexto anteriormente autenticado; uma claim válida continua acessível. A leitura não implementa revogação nem interrompe operações já iniciadas.

### Limite de correlação local

`go test -run TestTokenFingerprintBoundsRawInput -v .` verifica o limite bruto de 8 KiB, incluindo preenchimento ASCII e Unicode. O hash não representa uma autenticação.
