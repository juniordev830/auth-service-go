# Candidato educacional interno 0.1.1

Exemplo local no pacote main, sem dependências externas de execução. Não é
um serviço comercial, não abre porta nem inclui credenciais reais. Requer a
versão Go declarada no go.mod. Nenhuma licença autoral está declarada; este
pacote não concede direito de redistribuição. O compilador, runtime e
ferramentas de desenvolvimento não são distribuídos.

No clone, com Go e Python 3 já instalados:

```sh
python3 scripts/package_candidate.py auth-exemplo-0.1.1.zip
python3 scripts/test_candidate.py
go test -run '^$' -bench BenchmarkVerifyJWT -benchmem -count 5
```

A lista explícita de fontes, testes e scripts de empacotamento, metadados
fixos e manifesto SHA-256 tornam o ZIP reproduzível. O destino deve ser novo
e o ZIP é preparado em diretório temporário privado, com arquivo em modo
0600 ou mais restrito em POSIX, publicado somente após estar completo por hard link
exclusivo, sem sobrescrever um arquivo existente. O empacotador recusa fontes com links simbólicos ou
múltiplos hard links, inclusive pela inspeção do descritor aberto. Cada fonte tem limite de 2 MiB,
conferido no descritor e nos bytes lidos, antes de criar o ZIP. Após a leitura,
compara identidade, modo, links, tamanho e tempos de modificação/alteração
do descritor e do caminho, recusando alterações detectáveis ou substituição.
Antes de montar o ZIP e imediatamente antes de publicá-lo, compara novamente
a identidade e os metadados de cada fonte com os valores coletados na leitura.
Se detectar mudança em uma fonte já lida, recusa a publicação e limpa o temporário.
Não é uma captura atômica de todos os arquivos; não edite o checkout durante
o empacotamento. Se a gravação falhar antes da publicação, o destino é
preservado e o diretório temporário é limpo em saídas normais. Falhas de
limpeza ou interrupções abruptas podem deixar temporários. A publicação
requer suporte a hard links no mesmo sistema de arquivos e não garante
durabilidade após queda de energia. Use
checkout e diretório de destino confiáveis; esta checagem não é um sandbox
contra mudanças adversariais no caminho. No Windows, as ACLs dependem do
ambiente.

O teste gera duas cópias, verifica hashes, extrai, reconstrói o ZIP e
compara os bytes. A demonstração, o comando de ajuda, a rejeição de argumento desconhecido e toda a suíte Go, incluindo HTTP em
loopback, são executados na extração sem buscar dependências. O comando `--demo` mostra apenas 401, 403 e 204 observados no middleware em memória, sem abrir portas ou revelar credenciais. Regressões
Python verificam permissões, destino exclusivo e rejeição de fontes ligadas
com dados inteiramente fictícios. O benchmark mede somente a verificação
local de JWT fictício; não estima capacidade de produção.

O formato é fechado: apenas os membros documentados, sem nomes repetidos,
variações de caixa, extensões de cabeçalho ou UTF-8 cru inválido. Não é
implementação JWT genérica. Todos os caminhos de validação exigem sujeito com conteúdo gráfico além de espaços ou marcas isoladas, sem controles de apresentação. A emissão conserva a identidade válida ao ajustar espaços externos; sujeitos legados recusados requerem revisão e nova emissão pelo hospedeiro, sem normalização silenciosa durante a verificação. Para reverter, preserve as fontes da versão
anterior e recompile; não há banco ou migração. Não volte a aceitar tokens
ambíguos. A aplicação hospedeira precisa de autenticação, autorização por
recurso, revogação, TLS e tratamento de segredos próprios antes de produção.
