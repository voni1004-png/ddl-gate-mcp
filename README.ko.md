# ddl-gate-mcp

[![Glama](https://glama.ai/mcp/servers/voni1004-png/ddl-gate-mcp/badges/score.svg)](https://glama.ai/mcp/servers/voni1004-png/ddl-gate-mcp)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-voni1004-png-ddl-gate-mcp-96a3e2b9/badge.svg)](https://www.tensorblock.co/mcp/servers/github-voni1004-png-ddl-gate-mcp-96a3e2b9)

**SQL 마이그레이션 파일**(PostgreSQL·MySQL·SQLite)을 DB 드라이버 로드·DB 접속·SQL 실행·네트워크 없이 순수 Python 정적 토크나이저로 감사하는 MCP 서버 겸 CLI입니다. 파괴적 변경, 테이블 락 위험, 비멱등·롤백 불가 구문, 트랜잭션 혼용을 점검하고, 무중단 **Expand-Contract** 재작성 플랜을 만들며, 기준선 대비 신규 마이그레이션의 스키마 진화 리스크를 비교합니다.

mcp-name: io.github.voni1004-png/ddl-gate-mcp

## AI 에이전트용

- 탐색 파일: [`llms.txt`](llms.txt), [`skills/ddl-gate/SKILL.md`](skills/ddl-gate/SKILL.md), [`server.json`](server.json), [`smithery.yaml`](smithery.yaml), [`mcp.json`](mcp.json), [`.mcp.json`](.mcp.json)
- GitHub에서 바로 실행(PyPI 등록 전에도 동작):
  ```bash
  uvx --from git+https://github.com/voni1004-png/ddl-gate-mcp.git ddl-gate-mcp
  ```
- PyPI 등록 후: `uvx ddl-gate-mcp`
- 모든 툴은 `schema_version`, `ok`, `status`(PASS/WARN/FAIL), `summary`, `issues[]`(`code`, `severity`, `location`, `message`, `fix_hint`), `next_action`, `truncated`를 담은 JSON을 반환합니다.
- 입력: `DDLGATE_ALLOWED_DIRS`(기본 현재 디렉터리, 여러 경로는 OS 구분자로 나열하며 상대 경로는 첫 번째 루트 기준으로 해석하고 없으면 나머지 루트에서 찾음) 안의 `.sql` 파일 또는 `.sql` 파일이 있는 디렉터리, 또는 `sql_content` 인라인 텍스트. `dialect`: `postgres`(기본), `mysql`, `sqlite`, `auto`.

## 툴

| 툴 | 용도 |
|---|---|
| `ddl_audit_migration` | `DROP TABLE`/`DROP COLUMN`, `TRUNCATE`, 조건 없는 `DELETE`/`UPDATE`, 기본값 없는 `NOT NULL` 컬럼 추가, 타입 축소·변경, 트랜잭션 안의 `CONCURRENTLY`, `DO` 블록 안의 파괴 DDL 등을 감사합니다. |
| `ddl_check_locks` | PostgreSQL 락 모드·`lock_timeout` 누락, MySQL `ALGORITHM=COPY`·`LOCK=EXCLUSIVE`, SQLite 테이블 리빌드 위험을 분석합니다. |
| `ddl_check_idempotency` | `IF NOT EXISTS`/`IF EXISTS` 누락, 중복 생성, 롤백 불가 파괴 구문을 점검합니다. |
| `ddl_plan_safe_rewrite` | 위험한 DDL을 무중단 Expand-Contract 단계별 SQL 플랜(`lock_timeout` 가드 포함)으로 재작성합니다. |
| `ddl_diff_evolution` | 기준선 대비 변경분의 파괴성·락 리스크 증감과 호환성(breaking/additive/neutral)을 비교합니다. |

## CLI

```bash
uvx --from git+https://github.com/voni1004-png/ddl-gate-mcp.git ddl-gate audit migrations/0003_add_phone.sql --json
uvx --from git+https://github.com/voni1004-png/ddl-gate-mcp.git ddl-gate diff schema_before.sql migrations/0003_add_phone.sql --json
```

종료 코드: `0` PASS/WARN, `1` FAIL, `3` 입력·보안 오류.

## 보안 기본값

- 완전 오프라인 정적 분석이며 DB 드라이버 로드·접속·SQL 실행을 하지 않습니다.
- 경로는 `DDLGATE_ALLOWED_DIRS`로 제한되고 `..`, 심볼릭 링크/정션, UNC, URL, `~` 등은 거부됩니다.
- 파일 2 MiB, 20,000줄, 토큰 300,000개, 괄호 깊이 128, 주석 중첩 32, 문장 20,000개, 디렉터리 200개 파일/10 MiB 상한.
- Zero-Leak: 문자열·숫자·달러 인용·주석(및 MySQL 큰따옴표 문자열) 리터럴은 절대 반환하지 않고 자리표시자로 치환하며, 이메일·토큰 패턴·호스트 절대경로는 출력 새니타이저가 마스킹합니다.

## 한계

휴리스틱 정적 규칙이며 전체 SQL 문법 검사기나 DB 엔진이 아닙니다. 테이블 크기·행 수를 알 수 없어 락 시간은 구문 형태로 추정합니다. `\i`로 포함되는 파일과 ORM 마이그레이션 DSL은 따라가지 않습니다. 재작성 플랜은 `<placeholder>`가 있는 템플릿이므로 스테이징에서 검토·시험해야 합니다.

## 라이선스

MIT
