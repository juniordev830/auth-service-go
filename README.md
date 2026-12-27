# Auth Service Go

Projeto educacional para emitir e verificar JWTs HS256 e aplicar papéis a um `http.Handler`. O programa em [main.go](main.go) imprime uma mensagem de orientação e oferece uma demonstração em memória; não inicia servidor nem cria usuários.

## Executar e testar

Use a versão de Go declarada em [go.mod](go.mod) (1.26.12 nesta revisão). Na raiz:

```bash
go run .
go run . --demo
go run . --help
go test -race ./...
go vet ./...
go build ./...
```

O comando `--demo` executa o middleware real sobre requisições sintéticas
em memória, com segredo aleatório e efêmero. Mostra somente os códigos HTTP
observados:

```text
Missing credential: 401
User credential: 403
Admin credential: 204
```

Não abre portas, não usa dados reais nem imprime JWTs ou segredos.
Argumentos desconhecidos retornam código 2; uma falha na demonstração
retorna código 1.

O projeto não tem dependências externas no módulo. O [GitHub Actions](.github/workflows/ci.yml) usa a versão declarada no módulo, roda os testes com detector de corridas, `go vet`, compilação e `govulncheck` (biblioteca padrão e dependências).

## Usar em um handler existente

Use `NewBearerMiddleware` para validar o token e aplicar os papéis permitidos. O trecho abaixo pressupõe um mux e tratamento de erro no ponto de montagem da aplicação. O segredo deve vir do ambiente ou de um gerenciador de segredos, nunca do código.

```go
guard, err := NewBearerMiddleware(os.Getenv("JWT_SECRET"), "admin")
if err != nil {
    return err
}
mux.Handle("/admin", guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    w.WriteHeader(http.StatusNoContent)
})))
```

Em um handler protegido, use `VerifiedClaim(r.Context())` se a lógica precisar do usuário ou do papel verificado. Sem papéis configurados, o middleware admite `user` e `admin` com JWT válido. Para integrar outra camada HTTP sem o middleware, passe a requisição inteira a `VerifyAuthorizationRequest`, que exige exatamente um cabeçalho de autorização. O leitor `VerifyAuthorizationHeader` recebe só um valor e não deve ser usado como substituto da validação da requisição inteira.

- Credencial ausente ou inválida: **401** com `WWW-Authenticate`.
- Credencial válida sem papel permitido: **403**.
- O middleware define por padrão, inclusive nas respostas autenticadas, `Cache-Control: no-store` e `X-Content-Type-Options: nosniff`. Um handler hospedeiro pode substituir explicitamente essa política; mantenha `no-store` em respostas com dados privados.
- Tokens e segredos não fazem parte das respostas do middleware.

## Mapa de arquitetura

<!-- mapa-arquitetura: referencia-2026-12-17 -->

```mermaid
flowchart TD
    subgraph MAPA["Autorização HTTP e JWT"]
        demo("CLI --demo<br/>main.go · requisições em memória")
        caller("Handler hospedeiro")
        middleware("Papéis e cache<br/>middleware.go")
        header("Cabeçalho HTTP<br/>http_authorization.go")
        bearer("Valor Bearer<br/>authorization.go")
        jwt("Emissão e codificação JWT canônica<br/>Política do identificador · main.go · jwt_object.go")
        result("Claim verificada / 401 / 403")
        demo -->|exercita| middleware
        caller -->|protege| middleware
        middleware -->|verifica| header
        header -->|extrai| bearer
        bearer -->|valida| jwt
        jwt ~~~ result
        middleware -->|decide acesso| result
    end
    classDef ui fill:#DCECFB,stroke:#587B9A,color:#172C42
    classDef rules fill:#DDF2E6,stroke:#498467,color:#193B2C
    classDef output fill:#FBE8D7,stroke:#A07146,color:#462D1A
    class caller,demo ui
    class middleware,header,bearer,jwt rules
    class result output
    style MAPA fill:#e4e8fb,stroke:#9b8cba,color:#232642
    linkStyle default stroke:#51466e,stroke-width:2px
```

O fluxo representa a demonstração em memória e o uso em um handler já existente, não um servidor incluído neste repositório.

## Mapa do código

| Arquivo | Responsabilidade |
| --- | --- |
| [main.go](main.go) | Emissão e verificação de JWT, validade, emissor, audiência e demonstração CLI local de autorização HTTP. |
| [authorization.go](authorization.go) | Leitura de um único valor Bearer. |
| [http_authorization.go](http_authorization.go) | Validação do cabeçalho na requisição inteira. |
| [middleware.go](middleware.go) | Regras de papel, respostas HTTP e claims verificadas no contexto. |
| `*_test.go` | Regressões de JWT e testes do fluxo HTTP em memória com `httptest`. |

## Limites

A verificação exige a codificação Base64URL canônica sem preenchimento e sem quebras de linha, evitando representações textuais alternativas para o mesmo JWT. A verificação usa HS256, segredo de pelo menos 32 bytes, emissor/audiência esperados e validação de `sub`, `role`, `iat` e `exp`. A duração máxima é de 24 horas mais 60 segundos de tolerância; datas assinadas extremas que excedem esse limite são rejeitadas sem overflow de inteiros. O identificador do usuário precisa ser UTF-8 válido e tem limite de 256 bytes. A emissão rejeita bytes inválidos em vez de alterar a identidade; a verificação recusa escapes JSON com surrogate UTF-16 sem par. Pares válidos, acentos, escrita RTL e emojis legítimos são preservados. A emissão, a verificação de JWT e a validação de claims em memória compartilham uma política de identificador: recusam controles C0/C1/DEL, controles de direção, separadores de linha/parágrafo e identificadores sem caractere gráfico além de espaços ou marcas isoladas. Controles são rejeitados antes de remover espaços externos; credenciais antigas com sujeitos fora dessa política precisam ser reemitidas com identidade revisada pelo hospedeiro. Isso não identifica homógrafos nem substitui a política de identidade e a autorização por recurso do hospedeiro. Não registre tokens nem segredos em logs.

O projeto não implementa login, cadastro, banco de usuários, revogação, renovação de tokens, limitação de requisições, TLS ou autorização por recurso. É um exemplo no pacote `main`, não um serviço pronto para expor nem um pacote importável independente. Antes de publicação, a aplicação hospedeira precisa cuidar desses controles.

Veja o [guia de validação](docs/GUIA_DE_VALIDACAO.md) e o [mapa de engenharia reversa](docs/ENGENHARIA_REVERSA.md).

Mantido por [João Junior](https://github.com/juniordev830).

## Candidato interno

O [guia do candidato 0.1.1](docs/CANDIDATO.md) documenta o pacote de fontes reproduzível, com testes e scripts para reconstruí-lo após extração. A criação do ZIP é exclusiva (modo 0600 em POSIX) e fontes com links simbólicos ou múltiplos hard links são recusadas. Cada fonte tem limite de 2 MiB, verificado também na leitura real; mudanças detectáveis de identidade ou metadados durante a leitura são recusadas antes de criar o ZIP. Esse controle não congela todo o checkout; não edite fontes durante o empacotamento. Em caso de falha de gravação, o empacotador tenta remover apenas o arquivo incompleto recém-criado. A verificação executa toda a suíte Go na extração, sem buscar dependências. O guia também inclui execução independente, medição local e limites da proteção de arquivos. O JWT desta demonstração exige exatamente os membros esperados, sem duplicatas, variantes de caixa ou parâmetros de cabeçalho desconhecidos. A licença autoral continua indefinida; não é uma distribuição comercial.
