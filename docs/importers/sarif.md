# SARIF 2.1.0 mapping

Generated from `v2/interop/sarif/2.1.0/import.json`; regenerate with `go test ./... -run TestMappingDocs -update` in `v2/interop/sarif`; do not edit.

- Format: `sarif`
- Source versions: SARIF 2.1.0 (OASIS) as written by CodeQL, semgrep, trivy, gitleaks, betterleaks and other static analysis tools
- Fields: 92 mapped, 48 ignored on purpose (66% mapped)

## Rules

- The conversion is sarif.Import; through package importer the input limits apply and the importer chooses the asset.
- Asset: Options.Repository (a receiver sets it from a verified identity); else the first repository a run names in versionControlProvenance (repositoryUri without user info, branch, revisionId); else Options.DefaultAsset or an unclassified asset named after the tool, with an issue.
- Severity: the security-severity score (result, then rule), else the result level, else the rule's default level, else medium. Type: the rule's tags, a CVE/GHSA rule id, else the tool name. Options.ToolType (sast, sca, secret, iac, web3), when set, decides the type and the tool techniques instead.
- A secret scanner's region snippet is masked (ctis.MaskSecretMatch), and the raw value and each secret-looking word of it are masked in every other field: title, description, message, properties, tags and fingerprints.
- Fingerprint: the result's fingerprints entry with the lowest key (hashed above 64 characters); partialFingerprints pass through.
- Data flow: the first threadFlow with a location, of the first 10 codeFlows (10 threadFlows each), becomes findings[].data_flow; at most ctis.MaxDataFlowSteps steps, in order. A step's role comes from its kinds (source, sink, sanitizer), else its message (starts with Source, Sink or Propagator; says sanitized), else its position: the first unmarked step is the source and the last the sink when no step is marked so. A malformed trace leaves the finding without a data flow and never fails it.
- Data flow paths are repository-relative: a file URI or absolute path is made relative to the run's originalUriBaseIds or to the root a relative path of the same flow reveals, else dropped (the step is kept); a path leaving the repository is dropped. Credentials in step snippets and messages are masked (ctis.RedactCodeSecrets); a secret finding's raw match is masked in its data flow as everywhere else. The data flow never feeds the fingerprint.

## Fields

| Source field | CTIS | Ignored because |
|---|---|---|
| `/$schema` | (container) |  |
| `/version` | `format check (only 2.1.0 is read)` |  |
| `/runs` | (container) |  |
| `/runs[]` | (container) |  |
| `/runs[]/tool` | (container) |  |
| `/runs[]/tool/driver` | (container) |  |
| `/runs[]/tool/driver/name` | `tool.name, findings[].tool (several runs)` |  |
| `/runs[]/tool/driver/version` | `tool.version` |  |
| `/runs[]/tool/driver/semanticVersion` | `tool.version (when no version)` |  |
| `/runs[]/tool/driver/informationUri` | `tool.info_url` |  |
| `/runs[]/tool/driver/fullName` |  | display name; name is kept |
| `/runs[]/tool/driver/organization` |  | the tool vendor's name; not a finding property |
| `/runs[]/tool/driver/rules` | (container) |  |
| `/runs[]/tool/driver/rules[]` | `rules[] (each rule a result resolves to) and the rule of each result` |  |
| `/runs[]/tool/driver/rules[]/id` | `rules[].rule_id, findings[].rule_id (rule lookup)` |  |
| `/runs[]/tool/driver/rules[]/name` | `rules[].name, findings[].rule_name` |  |
| `/runs[]/tool/driver/rules[]/shortDescription` | (container) |  |
| `/runs[]/tool/driver/rules[]/shortDescription/text` | `rules[].short_description, findings[].description, title (when the result has no message)` |  |
| `/runs[]/tool/driver/rules[]/fullDescription` | (container) |  |
| `/runs[]/tool/driver/rules[]/fullDescription/text` | `rules[].full_description` |  |
| `/runs[]/tool/driver/rules[]/fullDescription/markdown` |  | the markdown form of the description; the text is kept |
| `/runs[]/tool/driver/rules[]/help` | (container) |  |
| `/runs[]/tool/driver/rules[]/help/text` | `rules[].help` |  |
| `/runs[]/tool/driver/rules[]/help/markdown` |  | the markdown form of the help; the text is kept |
| `/runs[]/tool/driver/rules[]/helpUri` | `rules[].help_uri (http and https only), findings[].references` |  |
| `/runs[]/tool/driver/rules[]/defaultConfiguration` | (container) |  |
| `/runs[]/tool/driver/rules[]/defaultConfiguration/level` | `rules[].default_severity (when there is no security-severity), findings[].severity (when the result has no level)` |  |
| `/runs[]/tool/driver/rules[]/defaultConfiguration/enabled` |  | tool configuration |
| `/runs[]/tool/driver/rules[]/properties` | (container) |  |
| `/runs[]/tool/driver/rules[]/properties/tags` | `rules[].tags, findings[].tags, type, vulnerability.cwe_ids, owasp_ids` |  |
| `/runs[]/tool/driver/rules[]/properties/tags[]` | `rules[].tags, findings[].tags, type, vulnerability.cwe_ids, owasp_ids` |  |
| `/runs[]/tool/driver/rules[]/properties/precision` | `findings[].confidence` |  |
| `/runs[]/tool/driver/rules[]/properties/security-severity` | `rules[].default_severity, findings[].severity` |  |
| `/runs[]/tool/driver/rules[]/properties/cwe` | `rules[].cwe_ids, findings[].vulnerability.cwe_ids` |  |
| `/runs[]/tool/driver/rules[]/properties/cwe[]` | `rules[].cwe_ids, findings[].vulnerability.cwe_ids` |  |
| `/runs[]/tool/driver/rules[]/properties/owasp` | `findings[].vulnerability.owasp_ids` |  |
| `/runs[]/tool/driver/rules[]/properties/owasp[]` | `findings[].vulnerability.owasp_ids` |  |
| `/runs[]/tool/driver/rules[]/properties/ctis_id` | `rules[].id (the CTIS rule id the exporter wrote, when it is a free document reference; else rule-N), findings[].rule_ref` |  |
| `/runs[]/tool/driver/rules[]/properties/*` |  | other rule properties (CodeQL id, kind, name, description, problem.severity): duplicates of rule members or tool internals |
| `/runs[]/results` | (container) |  |
| `/runs[]/results[]` | `findings[]` |  |
| `/runs[]/results[]/ruleId` | `findings[].rule_id` |  |
| `/runs[]/results[]/ruleIndex` | `rule lookup` |  |
| `/runs[]/results[]/rule` | (container) |  |
| `/runs[]/results[]/rule/id` | `findings[].rule_id (when no ruleId)` |  |
| `/runs[]/results[]/rule/index` | `rule lookup` |  |
| `/runs[]/results[]/level` | `findings[].severity` |  |
| `/runs[]/results[]/kind` | `findings[].kind` |  |
| `/runs[]/results[]/baselineState` | `findings[].baseline_state` |  |
| `/runs[]/results[]/message` | (container) |  |
| `/runs[]/results[]/message/text` | `findings[].title (secrets masked)` |  |
| `/runs[]/results[]/locations` | (container) |  |
| `/runs[]/results[]/locations[]` | `findings[].location (the first location)` |  |
| `/runs[]/results[]/locations[]/physicalLocation` | (container) |  |
| `/runs[]/results[]/locations[]/physicalLocation/artifactLocation` | (container) |  |
| `/runs[]/results[]/locations[]/physicalLocation/artifactLocation/uri` | `findings[].location.path` |  |
| `/runs[]/results[]/locations[]/physicalLocation/artifactLocation/uriBaseId` |  | base of a relative uri on the scanning machine; the relative path is kept |
| `/runs[]/results[]/locations[]/physicalLocation/artifactLocation/index` |  | index into run.artifacts; the uri is kept |
| `/runs[]/results[]/locations[]/physicalLocation/contextRegion` | (container) |  |
| `/runs[]/results[]/locations[]/physicalLocation/contextRegion/startLine` | `findings[].location.context_start_line` |  |
| `/runs[]/results[]/locations[]/physicalLocation/contextRegion/snippet` | (container) |  |
| `/runs[]/results[]/locations[]/physicalLocation/contextRegion/snippet/text` | `findings[].location.context_snippet (credentials masked)` |  |
| `/runs[]/results[]/locations[]/physicalLocation/contextRegion/**` |  | other region members: the context starts at startLine and holds its text |
| `/runs[]/results[]/locations[]/physicalLocation/region` | (container) |  |
| `/runs[]/results[]/locations[]/physicalLocation/region/startLine` | `findings[].location.start_line` |  |
| `/runs[]/results[]/locations[]/physicalLocation/region/endLine` | `findings[].location.end_line` |  |
| `/runs[]/results[]/locations[]/physicalLocation/region/startColumn` | `findings[].location.start_column` |  |
| `/runs[]/results[]/locations[]/physicalLocation/region/endColumn` | `findings[].location.end_column` |  |
| `/runs[]/results[]/locations[]/physicalLocation/region/snippet` | (container) |  |
| `/runs[]/results[]/locations[]/physicalLocation/region/snippet/text` | `findings[].location.snippet (masked for secret scanners)` |  |
| `/runs[]/results[]/locations[]/logicalLocations` | (container) |  |
| `/runs[]/results[]/locations[]/logicalLocations[]` | (container) |  |
| `/runs[]/results[]/locations[]/logicalLocations[]/name` | `findings[].location.logical_location.name` |  |
| `/runs[]/results[]/locations[]/logicalLocations[]/fullyQualifiedName` | `findings[].location.logical_location.fully_qualified_name` |  |
| `/runs[]/results[]/locations[]/logicalLocations[]/kind` | `findings[].location.logical_location.kind` |  |
| `/runs[]/results[]/fingerprints` | (container) |  |
| `/runs[]/results[]/fingerprints/*` | `findings[].fingerprint (the lowest key)` |  |
| `/runs[]/results[]/partialFingerprints` | (container) |  |
| `/runs[]/results[]/partialFingerprints/*` | `findings[].partial_fingerprints` |  |
| `/runs[]/results[]/correlationGuid` | `findings[].correlation_id` |  |
| `/runs[]/results[]/suppressions` | (container) |  |
| `/runs[]/results[]/suppressions[]` | `findings[].suppression, status` |  |
| `/runs[]/results[]/suppressions[]/kind` | `findings[].suppression.kind` |  |
| `/runs[]/results[]/suppressions[]/status` | `findings[].suppression.status, status` |  |
| `/runs[]/results[]/suppressions[]/justification` | `findings[].suppression.justification` |  |
| `/runs[]/results[]/webRequest` | `findings[].evidence_items[http_exchange].http.request (capped, sensitive values marked)` |  |
| `/runs[]/results[]/webRequest/protocol` | `findings[].evidence_items[].http.request.http_version` |  |
| `/runs[]/results[]/webRequest/version` | `findings[].evidence_items[].http.request.http_version` |  |
| `/runs[]/results[]/webRequest/target` | `findings[].evidence_items[].http.request.url` |  |
| `/runs[]/results[]/webRequest/method` | `findings[].evidence_items[].http.request.method` |  |
| `/runs[]/results[]/webRequest/headers` | (container) |  |
| `/runs[]/results[]/webRequest/headers/*` | `findings[].evidence_items[].http.request.headers[] (Authorization, Cookie and API-key values marked sensitive)` |  |
| `/runs[]/results[]/webRequest/body` | (container) |  |
| `/runs[]/results[]/webRequest/body/text` | `findings[].evidence_items[].http.request.body` |  |
| `/runs[]/results[]/webRequest/body/binary` | `findings[].evidence_items[].http.request.body (base64)` |  |
| `/runs[]/results[]/webRequest/index` |  | index into run.webRequests; the inline object is kept |
| `/runs[]/results[]/webRequest/parameters` |  | the request's parameters; the target URL and body hold them |
| `/runs[]/results[]/webRequest/parameters/*` |  | the request's parameters; the target URL and body hold them |
| `/runs[]/results[]/webResponse` | `findings[].evidence_items[http_exchange].http.response (capped, sensitive values marked)` |  |
| `/runs[]/results[]/webResponse/protocol` | `findings[].evidence_items[].http.response.http_version` |  |
| `/runs[]/results[]/webResponse/version` | `findings[].evidence_items[].http.response.http_version` |  |
| `/runs[]/results[]/webResponse/statusCode` | `findings[].evidence_items[].http.response.status` |  |
| `/runs[]/results[]/webResponse/reasonPhrase` | `findings[].evidence_items[].http.response.reason` |  |
| `/runs[]/results[]/webResponse/headers` | (container) |  |
| `/runs[]/results[]/webResponse/headers/*` | `findings[].evidence_items[].http.response.headers[] (Set-Cookie values marked sensitive)` |  |
| `/runs[]/results[]/webResponse/body` | (container) |  |
| `/runs[]/results[]/webResponse/body/text` | `findings[].evidence_items[].http.response.body` |  |
| `/runs[]/results[]/webResponse/body/binary` | `findings[].evidence_items[].http.response.body (base64)` |  |
| `/runs[]/results[]/webResponse/noResponseReceived` | `findings[].evidence_items[].http.response (left out when true)` |  |
| `/runs[]/results[]/webResponse/index` |  | index into run.webResponses; the inline object is kept |
| `/runs[]/results[]/properties` | (container) |  |
| `/runs[]/results[]/properties/tags` | `findings[].tags` |  |
| `/runs[]/results[]/properties/tags[]` | `findings[].tags` |  |
| `/runs[]/results[]/properties/tags[]/**` |  | a tag that is not a string |
| `/runs[]/results[]/properties/security-severity` | `findings[].severity` |  |
| `/runs[]/results[]/properties/*` |  | other result properties (tool specific) |
| `/runs[]/results[]/codeFlows` | `findings[].data_flow (the first threadFlow with a location)` |  |
| `/runs[]/results[]/codeFlows[]` | (container) |  |
| `/runs[]/results[]/codeFlows[]/message` |  | the path's summary; each step keeps its own message |
| `/runs[]/results[]/codeFlows[]/message/**` |  | the path's summary; each step keeps its own message |
| `/runs[]/results[]/codeFlows[]/properties` |  | tool specific |
| `/runs[]/results[]/codeFlows[]/properties/**` |  | tool specific |
| `/runs[]/results[]/codeFlows[]/threadFlows` | (container) |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]` | `findings[].data_flow (the first with a location)` |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/id` |  | thread id; one flow is kept |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/message` |  | thread summary; each step keeps its own message |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/message/**` |  | thread summary; each step keeps its own message |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/initialState` |  | debugger state; not a step |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/initialState/**` |  | debugger state; not a step |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/immutableState` |  | debugger state; not a step |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/immutableState/**` |  | debugger state; not a step |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/properties` |  | tool specific |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/properties/**` |  | tool specific |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations` | (container) |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]` | `findings[].data_flow.sources[], intermediates[], sanitizers[] or sinks[] (in step order, index renumbered)` |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/kinds` | `findings[].data_flow.*[].type (source, sink, sanitizer)` |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/kinds[]` | `findings[].data_flow.*[].type (source, sink, sanitizer)` |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location` | (container) |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation` | (container) |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/artifactLocation` | (container) |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/artifactLocation/uri` | `findings[].data_flow.*[].path (repository-relative; absolute runner paths dropped)` |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/artifactLocation/uriBaseId` |  | base of a relative uri on the scanning machine; the relative path is kept |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/artifactLocation/index` |  | index into run.artifacts; the uri is kept |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/contextRegion` | (container) |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/contextRegion/startLine` | `findings[].data_flow.*[].context_start_line` |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/contextRegion/snippet` | (container) |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/contextRegion/snippet/text` | `findings[].data_flow.*[].context_snippet (credentials masked)` |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/contextRegion/**` |  | other region members: the context starts at startLine and holds its text |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/region` | (container) |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/region/startLine` | `findings[].data_flow.*[].line` |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/region/endLine` | `findings[].data_flow.*[].end_line` |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/region/startColumn` | `findings[].data_flow.*[].column` |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/region/endColumn` | `findings[].data_flow.*[].end_column` |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/region/snippet` | (container) |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/region/snippet/text` | `findings[].data_flow.*[].content (credentials masked)` |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/physicalLocation/region/**` |  | other region members (char offsets, source language) |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/logicalLocations` | (container) |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/logicalLocations[]` | (container) |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/logicalLocations[]/fullyQualifiedName` | `findings[].data_flow.*[].function` |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/logicalLocations[]/name` | `findings[].data_flow.*[].function (when no fullyQualifiedName)` |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/logicalLocations[]/**` |  | other logical location members |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/message` | (container) |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/message/text` | `findings[].data_flow.*[].label (credentials masked), step role` |  |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/location/**` |  | other location members (id, annotations, relationships) |
| `/runs[]/results[]/codeFlows[]/threadFlows[]/locations[]/**` |  | other thread flow location members (nesting level, execution order, state, module, stack) |
| `/runs[]/results[]/relatedLocations` |  | secondary locations; the primary location is kept |
| `/runs[]/results[]/relatedLocations[]/**` |  | secondary locations; the primary location is kept |
| `/runs[]/versionControlProvenance` | (container) |  |
| `/runs[]/versionControlProvenance[]` | `assets[] (when no repository is given)` |  |
| `/runs[]/versionControlProvenance[]/repositoryUri` | `assets[].value (user info removed)` |  |
| `/runs[]/versionControlProvenance[]/revisionId` | `assets[].properties.commit_sha` |  |
| `/runs[]/versionControlProvenance[]/branch` | `assets[].properties.branch` |  |
| `/runs[]/invocations` |  | how the tool ran (command line, environment, exit code): scan operation details, may hold paths and arguments of the build machine |
| `/runs[]/invocations[]/**` |  | how the tool ran: scan operation details |
| `/runs[]/artifacts` |  | the files the tool read; findings name their own file |
| `/runs[]/artifacts[]/**` |  | the files the tool read; findings name their own file |
| `/runs[]/originalUriBaseIds` | `roots stripped from absolute data flow paths (never stored)` |  |
| `/runs[]/originalUriBaseIds/**` | `roots stripped from absolute data flow paths (never stored)` |  |
| `/runs[]/columnKind` |  | column unit (UTF-16 or Unicode code points) |
| `/runs[]/automationDetails` |  | run category of a code-scanning upload |
| `/runs[]/automationDetails/**` |  | run category of a code-scanning upload |
| `/runs[]/properties` |  | run properties (tool specific) |
| `/runs[]/properties/**` |  | run properties (tool specific) |
| `/runs[]/tool/extensions` |  | tool plug-ins and query packs |
| `/runs[]/tool/extensions/**` |  | tool plug-ins and query packs |
