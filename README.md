# 互动记录权限与场地范围（合成数据样例）

会员空间平台（CRM）互动记录模块的权限矩阵、场地数据范围与审计切片。服务只使用虚构数据，不包含任何真实客户、联系人、公司或生产凭据。

## 交付内容

| 能力 | 实现 |
| --- | --- |
| 权限矩阵 | [`crm/permissions/matrix/interaction.yaml`](crm/permissions/matrix/interaction.yaml)：7 个角色 × 12 个接口逐项期望状态码（84 组合），另有 13 个跨角色场景 |
| 数据范围 | [`crm/security/scopes.py`](crm/security/scopes.py) 的 `apply_interaction_scope(query, user)`，接入详情 / 列表 / 检索 / 时间线 / 重复分组 / 历史 / 更新 / 删除 / 合并 |
| 身份适配 | [`crm/security/identity.py`](crm/security/identity.py)：网关注入的 `X-User-*` 头（必须带 `X-Gateway-Token`），或 `X-Service-*` 机器身份；两者同时出现按 401 拒绝。两个密钥都用 `hmac.compare_digest` 常数时间比较 |
| 审计 | 创建、更新、删除、批量、合并都写入 `crm_int.interaction_revision`，保留变更字段与快照 |
| 数据库 | PostgreSQL 16，Alembic 迁移，隔离 schema `crm_int` |
| 测试 | 202 个用例：84 个矩阵组合 + 13 个场景 + 范围/归属/批量/合并/身份/X-Sites 上界/空站点集合/service 读取开关/查询层 SQL 范围断言等边界用例；真连 PostgreSQL 16 运行。另有两个不连库的脚本：`scripts/offline_e2e.py`（289 项断言，含 84 组合的端到端 HTTP 复验）与 `scripts/selfcheck_offline.py`（48 项静态自检）；两者都只用项目依赖（fastapi/starlette/SQLAlchemy），不连库、不联网 |

## 角色与权限

| 角色 | read | write | manage | merge | bulk_write | 场地范围 |
| --- | --- | --- | --- | --- | --- | --- |
| `org_admin` | ✓ | ✓ | ✓ | ✓ | — | 全组织，不受场地限制 |
| `ops_manager` | ✓ | ✓ | ✓ | ✓ | — | 组织内本人场地 |
| `account_manager` | ✓ | ✓ | — | — | — | 组织内本人场地 |
| `sales` | ✓ | ✓ | — | — | — | 组织内本人场地 |
| `finance` | — | — | — | — | — | 无互动记录权限，所有接口 403 |
| `viewer` | ✓ | — | — | — | — | 组织内本人场地，只读 |
| `service` | — | — | — | — | ✓ | 默认仅 `POST /bulk`；读取需显式开关（见下） |

权限字符串为 `crm.interaction.read` / `.write` / `.manage` / `.merge` / `.bulk_write`。更新与删除要求 `write`，且仅记录 `owner_user_id` 本人，或持有 `crm.interaction.manage` 的 `org_admin` / `ops_manager`；其余角色对他人记录返回 403 `owner_only`。

### service 为什么默认读不到互动记录

需求只约束了两句话：批量写入接口只允许 `service` 调用方（用户令牌一律 403），以及 `finance` 无互动权限、访问任何互动端点返回 403。权限矩阵里 `service` 的 `permissions` 只有 `crm.interaction.bulk_write`、`site_scope: none`，**没有 `crm.interaction.read`**；读授权来自用户角色的 `read` 加 org/site 范围。因此 service 读端点返回 403 `permission_denied` 是“矩阵里没授予 read”的直接结果，与 `finance` 的 403 走同一条路径：先权限、后范围，且 403 在任何数据库谓词之前抛出。

真实同步场景需要读权限时用部署开关，而不是改矩阵：

| 变量 | 默认 | 语义 |
| --- | --- | --- |
| `INTERACTION_SERVICE_READ_ENABLED` | `false` | `true` 时 service 身份获得 `crm.interaction.read`，范围固定为本组织全部场地（组织级只读同步身份），跨组织仍 404；写路由仍要求 `crm.interaction.write`，service 不持有，因此改/删/建仍 403。矩阵 YAML 不随开关变化，默认口径不变 |

开关在 `crm.config.Settings` 解析，只接受 `true/false/1/0/yes/no/on/off`（忽略大小写与首尾空白）；**只有变量未设置时才用默认 `false`**，显式留空（`INTERACTION_SERVICE_READ_ENABLED=`）或写错（如 `ture`）都直接 `ConfigError` 启动失败，不静默放行。可单独复核：`python scripts/flag_behavior.py`（原始输出 `docs/checks/55-flag-fail-closed.log`）。

## 数据范围规则

1. 场地范围的唯一来源是服务端 IAM 桩 `iam_site_grants()` + `resolve_site_scope()`：按 `(user_id, org_id)` 查授权，**不读任何请求头**。
2. 有效范围：`org_admin` → 组织内全部场地（`all_sites=True`）；有授权 → 授权列表；无授权（含授权属于其他组织）→ 空集合。
3. 所有查询先限定 `org_id` 与 `deleted_at IS NULL`；非 `all_sites` 再限定 `site_id IN (有效场地集合)`，集合为空时编译为 `false()`，宁可全部隐藏也不放开。
4. `X-Sites` 只是网关声明的作用范围**上界**，只能收窄、不能放大：声明的场地必须是 IAM 已授权给该用户且属于调用组织的场地，否则 403 `site_out_of_scope`（这是“声明了没下发的权限”，属于越权声明）；`*` 与任何非 UUID 都是 403，不再有“仅管理员可用通配符”这一路径。`org_admin` 不带 `X-Sites` 或带空值仍是全组织；带具体场地则被收窄到该场地。
5. **空站点集合不是权限错误**。受场地约束的调用方把 `X-Sites` 声明为空（或 IAM 对该 `(user_id, org_id)` 没有授权）时，有效站点集合为空，此时按普通数据范围规则回答：列表 / 检索 / 时间线 / 重复分组 / 统计 → **200 + 0 条**；详情 / 历史 → **404 `interaction_not_found`**。403 只剩两种情况：角色本身没有该接口权限（如 `finance`），以及写入/过滤时显式指定了越权场地。
6. 范围外记录、跨组织记录、已删除记录、随机 UUID 均返回同一个 404 载荷（`interaction_not_found`），不区分“无权限”与“不存在”。
7. 显式用 `site_id` 查询范围外场地、或向范围外场地写入，返回 403 `site_out_of_scope`，而不是空列表或静默成功。
8. 关键字检索先套用同一范围查询，再匹配 `subject` / `minutes`；因此范围外记录及其 `snippet` 不会出现在结果中。
9. 机器身份 `service` 默认不能走任何用户读取/写入路由：`apply_interaction_scope` 的**第一条语句**即拒绝没有 `read` 的 service Principal（早于任何谓词，避免用空结果掩盖越权）。只有 `INTERACTION_SERVICE_READ_ENABLED=true` 的部署里，service 才带 `read` 并落到与用户相同的 org 谓词上；写路由始终由 `crm.interaction.write` 关死。

## 接口

前缀 `/api/v1/interactions`，共 12 个操作：

| 方法 | 路径 | 权限 | 说明 |
| --- | --- | --- | --- |
| GET | `/api/v1/interactions` | read | 分页列表，支持 site/contact/kind/owner/occurred 过滤 |
| POST | `/api/v1/interactions` | write | 创建，自动写入 owner 与创建审计 |
| GET | `/api/v1/interactions/search?q=` | read | 关键字检索（2–100 字符），返回命中片段 |
| GET | `/api/v1/interactions/timeline?contact_id=` | read | 联系人时间线 |
| GET | `/api/v1/interactions/duplicates` | read | 重复分组，可选 contact/site/窗口分钟 |
| GET | `/api/v1/interactions/stats` | read | 统计：按 kind 分组计数 + 总数，先套数据范围 |
| POST | `/api/v1/interactions/bulk` | service | 批量创建，仅机器身份，最多 `INTERACTION_MAX_BULK_ITEMS` 条 |
| POST | `/api/v1/interactions/merge` | merge | 合并，仅 `org_admin` / `ops_manager`，源记录软删除 |
| GET | `/api/v1/interactions/{id}` | read | 详情 |
| GET | `/api/v1/interactions/{id}/history` | read | 审计历史 |
| PATCH | `/api/v1/interactions/{id}` | write | 更新，本人或 manage 角色 |
| DELETE | `/api/v1/interactions/{id}` | write | 软删除，本人或 manage 角色，204 |

统一错误信封：

```json
{"error": {"code": "interaction_not_found", "message": "interaction not found", "details": {}, "request_id": "..."}}
```

错误码：401 `unauthenticated`、403 `permission_denied` / `owner_only` / `site_out_of_scope`、404 `interaction_not_found`、422 `validation_failed`。

## 快速开始

要求 Python 3.11+、PostgreSQL 16。

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt

export INTERACTION_DATABASE_URL='postgresql+psycopg://USER@HOST:5432/DATABASE'
export APP_ENV=development
export INTERACTION_IDENTITY_MODE=dev   # 仅本机；生产禁止
alembic upgrade head
uvicorn crm.main:app --host 127.0.0.1 --port 8000
```

`dev` 模式只接受头部身份，供本机联调；服务端默认是 `gateway`，`APP_ENV=production` 时 `dev` 会在启动阶段被拒绝，`gateway` 模式缺少 `INTERACTION_GATEWAY_TOKEN` 同样启动失败——两种模式都失败关闭。生产必须使用网关模式并配置令牌：

```bash
export APP_ENV=production
export INTERACTION_IDENTITY_MODE=gateway
export INTERACTION_GATEWAY_TOKEN='<gateway secret from your secret manager>'
export INTERACTION_SERVICE_TOKEN='<service secret from your secret manager>'
```

配置全部来自环境变量，不落配置文件、不入库：

| 变量 | 必填 | 默认 | 说明 |
| --- | --- | --- | --- |
| `INTERACTION_DATABASE_URL` | 是 | — | SQLAlchemy URL；密码走密钥管理或 `PGPASSWORD` |
| `APP_ENV` | 否 | 空 | 设为 `production` 时拒绝 `dev` 身份模式；生产必须显式设置 |
| `INTERACTION_IDENTITY_MODE` | 否 | `gateway` | 默认 `gateway`，校验 `X-Gateway-Token`；`dev` 仅本机联调，且 `APP_ENV=production` 时启动失败 |
| `INTERACTION_GATEWAY_TOKEN` | gateway 模式 | 空 | 只从环境变量读取，仓库内无字面量；gateway 模式下**未配置则启动失败**（`ConfigError`，失败关闭）；运行时以 `hmac.compare_digest` 比较，缺失/错误一律 401 |
| `INTERACTION_SERVICE_TOKEN` | 使用批量接口时 | 空 | 常数时间比较；空值失败关闭 |
| `INTERACTION_SERVICE_READ_ENABLED` | 否 | `false` | 是否给 service 身份 `crm.interaction.read`；默认关闭（fail closed），只有 `true` 才开启且仍受组织谓词约束，写权限不受影响；只有未设置时才取默认，空串/纯空白/未知值（如 `ture`）一律启动时 `ConfigError` 并写明允许值 |
| `INTERACTION_MAX_BULK_ITEMS` | 否 | 100 | 批量上限，超出 422 `bulk_limit_exceeded` |
| `INTERACTION_DUPLICATE_WINDOW_MINUTES` | 否 | 1440 | 重复分组默认窗口 |
| `INTERACTION_MAX_PAGE_SIZE` | 否 | 100 | 分页上限 |

### 身份头示例（仅 dev 模式）

```bash
curl -s http://127.0.0.1:8000/api/v1/interactions \
  -H 'X-User-Id: 99999999-9999-4999-8999-999999999999' \
  -H 'X-Org-Id: 11111111-1111-4111-8111-111111111111' \
  -H 'X-Roles: sales'
```

场次范围不在请求头里，而是由 IAM 授权决定；`X-Sites` 只在网关需要把某个调用方临时收窄到更小场地集合时才带（值必须是该用户已获授权场地，否则 403 `site_out_of_scope`）。

机器身份：`X-Service-Id` + `X-Service-Token` + `X-Org-Id`，不能与 `X-User-Id` 同时出现。

## 测试

三条命令分工明确，第一条是评审首选入口（装好项目依赖即可验完 AC1–AC4，不必连库、不必联网）：

| 命令 | 依赖 | 覆盖什么 |
| --- | --- | --- |
| `python scripts/offline_e2e.py` | 项目依赖 `requirements.txt`（fastapi / starlette / SQLAlchemy / pydantic）；不连数据库、不联网、不起容器 | 84 个角色×接口组合与 AC1–AC4，全部走真实 HTTP 栈 |
| `python scripts/selfcheck_offline.py` | 项目依赖 `requirements.txt`（PyYAML / SQLAlchemy）；不连数据库、不联网 | 静态不变量（矩阵/YAML/头解析/令牌比较）。**不含 HTTP 行为，不是 AC 验证器** |
| `python scripts/run_pytest.py` | 项目依赖 + PostgreSQL 16（见下） | 202 个用例，额外覆盖迁移、并发与 PG 类型语义 |

AC 与离线断言一一对应，数字即末行断言计数：

| AC | 断言 | offline_e2e 输出行 |
| --- | --- | --- |
| AC1 | 7 角色 × 12 接口逐格比对状态码 + 13 个声明场景 | `[ok] AC1 matrix: 7 roles x 12 endpoints (163 checks)` / `[ok] AC1 matrix: declared scenarios (22 checks)` |
| AC2 | `sales` 改他人 403 `owner_only`、改自己 200 | `[ok] AC2 ownership rule (8 checks)` |
| AC3 | 范围内记录 `IN_SCOPE_SNIPPET_*` 标记必须在，范围外记录 `OUT_OF_SCOPE_SNIPPET_*` 标记必须不在（断言在 JSON 序列化后的响应文本上） | `[ok] AC3 search scope and snippets (13 checks)` |
| AC4 | `finance` 12 个接口全 403 | `[ok] AC4 finance denied on every endpoint (24 checks)` |

末行 `OFFLINE E2E OK (289 checks, 84 role-endpoint combos)`、退出码 0 即为全部通过。

```bash
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt                 # fastapi / starlette / SQLAlchemy / pydantic
python scripts/offline_e2e.py                   # 不连数据库、不联网、不起容器
docker compose up -d --wait postgres            # 仅 pytest 需要 PostgreSQL 16
python scripts/run_pytest.py
```

`scripts/offline_e2e.py` 用内存 SQLite（`StaticPool` 保持单一连接）建表、挂上真实 `crm.main:app`，通过 starlette `TestClient` 走完整 HTTP 栈：84 个角色×接口组合逐一比对 YAML 期望状态码，再跑归属（AC2）、`finance` 全 403（AC4）、检索范围与 snippet（AC3）、批量仅 service、service 读取开关（默认关 403，开启后组织级只读且跨组织 404，显式空串启动失败）、合并仅 `org_admin`/`ops_manager`、`org_admin` 不受场地限制、空站点集合语义等场景，末行打印 `OFFLINE E2E OK (289 checks, 84 role-endpoint combos)`。它依赖的是项目自身依赖（fastapi/starlette/SQLAlchemy），不连数据库、不联网、不起容器。模型层的 JSONB 列用 `JSON().with_variant(JSONB, "postgresql")` 做方言自适应，因此 SQLite 能建同样的表，而生产 DDL 与 Alembic 迁移不变。

pytest 需要一个可清空的 PostgreSQL 16 数据库。`tests/conftest.py` 每次会话删除并重建 schema `crm_int`（同时清理 `public.alembic_version`，避免第二次运行误判迁移已到 head），再执行 `alembic upgrade head`。仓库自带 `docker compose` 片段可一条命令起库：

```bash
docker compose up -d --wait postgres
export INTERACTION_TEST_DATABASE_URL='postgresql+psycopg://postgres@127.0.0.1:5432/postgres'
python -m pytest -q
```

`scripts/run_pytest.py` 是同一条命令的包装：它用 `INTERACTION_DATABASE_URL`，或 `PGHOST`/`PGPORT`/`PGUSER`/`PGDATABASE`（默认值即上面 compose 发布的回环地址、5432、postgres、postgres）组装 DSN，再执行 `pytest -q`；`INTERACTION_IDENTITY_MODE` 默认取 `dev`（仅本机联调）。

最近一次本机结果：`202 passed`（PostgreSQL 16.16，schema `crm_int`；原始输出见 `docs/checks/59-query-scope-sql.log`，退出码 0）。历史原始输出见 [`docs/checks/`](docs/checks/)；其中 `docs/checks/53-anon-codeload-r12.log` 是把匿名 codeload 归档解包后重跑三个脚本的原始输出（selfcheck 48 checks、offline e2e 289 checks / 84 combos、pytest 197 passed），`docs/checks/54-alembic-cycle-r12.log` 是 `upgrade head → current → downgrade base → upgrade head` 全循环的原始输出（每步退出码 0）。

覆盖重点：

* YAML 矩阵每一行都由 pytest 参数化执行，并校验“矩阵组合数 = 角色数 × 接口数”，防止漏项。
* AC2：`sales` 改/删自己 200/204、改/删他人 403 `owner_only`。
* 查询层范围：`tests/test_query_scope.py` 挂 `before_cursor_execute` 抓真实 SQL，断言 list/timeline/search/duplicates 的 SELECT 都带 `org_id` 与 `site_id IN`、不含 `1=1`；只放范围外记录时四个接口均 0 条。
* AC3：跨场地关键字命中时，结果中既无该记录 ID 也无其 snippet。两条记录各带一个由自身 id 派生的正文标记（`IN_SCOPE_SNIPPET_*` / `OUT_OF_SCOPE_SNIPPET_*`），断言是“范围内标记必须在、范围外标记必须不在”的字符串包含判断，跑在 JSON 序列化后的响应文本上，而不是只看 `total`；另用未加范围的原始计数做反向对照。
* AC4：`finance` 对 12 个接口全部 403。
* `org_admin` 不受场地限制；`service` 只能批量写；`viewer` 只读；跨组织/不存在返回同构 404。
* 安全回归：带合法用户头但缺 `X-Gateway-Token` → 401；默认模式不接受头部身份；`APP_ENV=production` + `dev` 启动失败；gateway 模式未配置 `INTERACTION_GATEWAY_TOKEN` 时启动失败（不静默信任任何请求头）；`INTERACTION_SERVICE_READ_ENABLED` 显式留空（`""` / 纯空白）或写错都 `ConfigError` 且应用不启动，只有变量未设置才取默认 `false`。
* 常数时间比较：用记录型 `hmac.compare_digest` 桩证明前缀不同、后缀不同、等长首尾不同、全不同长度的令牌都只经过一次比较并产出同一条 `invalid gateway token`；缺失头在比较前即 401。
* `X-Sites` 上界：`tests/test_sites_upper_bound.py` 参数化覆盖 2 个合法收窄、7 个越界声明（跨组织场地、混入合法场地的越界、`*`、纯文本、非 UUID、未授权的随机场地、形式合法但未下发）、200 条超长声明，以及跨组织调用方与 service 身份。
* 空站点集合语义：3 个空声明（`""`、`" , "`、`",,,"`）对读路径返回 200 + 0 条，详情与历史返回 404 `interaction_not_found`；受场地约束角色不会因为“没有场地”被升级成 403。

不依赖数据库的静态自检（解析矩阵、编译 scope SQL、校验身份/令牌失败关闭）：

```bash
python scripts/selfcheck_offline.py
# ...
# OFFLINE SELF-CHECK OK (48 checks)
```

## 目录

```text
crm/
  api/                 # 路由与依赖（12 个操作）
  permissions/         # 权限常量、YAML 加载器、矩阵
  security/            # 身份、权限、数据范围
  services/            # 业务逻辑与审计
  models.py            # Interaction / InteractionRevision
  main.py              # 应用、错误信封、request-id
alembic/               # 迁移
tests/                 # 202 个用例
scripts/               # offline_e2e.py（SQLite 端到端）/ selfcheck_offline.py（静态自检），均不连库、不联网，但需先装 requirements.txt；run_pytest.py 连 PostgreSQL 16 跑 pytest
docs/checks/           # 原始运行日志
```

## 已知边界

* 身份为 S2-IAM 网关头的测试桩；生产由网关剥离外部同名头后注入 `X-Gateway-Token` 与 `X-User-*`，应用默认 `gateway` 并对未配置令牌失败关闭。`dev` 模式只允许显式设置且非 `APP_ENV=production`。本仓库不实现 IAM 本体，`iam_site_grants()` 是可替换的本地桩。
* 检索使用 `ILIKE` + 通配符转义，适合中小数据量；更大规模建议迁移到 `tsvector` 或独立搜索服务，但必须先保持同一范围函数。
* 重复分组在应用层按 `contact_id + kind + 时间窗` 聚合，单次查询上限受分页约束，不是全库扫描。
* 合并为软删除源记录并写审计，不提供物理清除接口；保留期由平台数据治理策略决定。
* service 读权限默认关闭：矩阵只给它 `bulk_write`，所以读端点 403 是“未授予 read”的结果；真实同步场景用 `INTERACTION_SERVICE_READ_ENABLED=true` 在部署期显式开启，不改矩阵、不新增角色。
* 未包含限流、审计导出、跨模块事件总线；这些属于平台公共能力。
