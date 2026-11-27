# Arcanum API contract

`openapi.yaml` is API version 1 of Arcanum as an OpenAPI 3.1 file: the thirteen endpoints of design section 6, their schemas, the error codes of section 6.7 and the two security schemes. There is no client library (decision 52): a backend writes its own calls, by hand or from this file. The rules a client follows (service-token renewal, token cache, mapping of `409`, the return-URL handler, the event poller) are in the integration guide, [`../docs/integration-guide.md`](../docs/integration-guide.md).

## Kept true by CI

`ci/run.sh api` (the `api` job of the workflow) does three things:

1. `check.py spec`: the file is valid OpenAPI 3.1 (`openapi-spec-validator`).
2. `ci/arcanum-tests.sh`: `go vet`, `go test -race ./...` and `staticcheck` against a throwaway Postgres, with `ARCANUM_EXCHANGE_LOG` set, so that every call the acceptance tests make through a handler is appended to a log (method, path, query, whether each proof was sent, request, status, headers, response; no credential).
3. `check.py exchanges <log>`: every exchange is validated against the file, with `jsonschema` (another implementation than the service's). It fails when an operation, a status, a content type or a documented header is missing or wrong, when a body does not validate (an extra field fails too: the schemas are closed), when a success answer comes without the proof the operation needs, or when an operation has no success answer in the log. `TestOpenAPIListsEveryRoute` fails when the file and the routes the listeners serve differ.

The log is the test suite: a new test is a new check, with nothing to register. The tests that feed the service data it could not have written itself (events of an invented type) are kept out of the log (`suppressRecording`).

```sh
pip install openapi-spec-validator jsonschema pyyaml referencing
ci/run.sh api                      # about two minutes; needs Docker
api/check.py spec                  # the file alone
```
