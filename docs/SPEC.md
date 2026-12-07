# 景区高山索道检修规程检索系统 契约与数学规格 (`cableway_ops_rag`)

## 1. 数据结构与字段契约

### 1.1 文本清洗与偏移映射 (`grip_dialog_lexer`)
- 输入：`raw_query: str`、`turns: Sequence[DialogTurn]`。
- 输出：`LexedQuery`，包含：
  - `normalized_query: str`：剥离零宽符（`\u200b`..`\u200f`、`\u2060`、`\ufeff`、`\ufe0f`）及组合音标后执行 NFKC 全半角归一化的文本。
  - `char_map: tuple[tuple[int, int, int, int], ...]`：长度等于 `len(normalized_query)`，每项为 `(raw_char_start, raw_char_end, raw_byte_start, raw_byte_end)`。
  - 不变式：对任意合法归一化区间 `[i, j)`，调用 `slice_raw_by_norm(i, j)` 返回 `raw_query[c0:c1]` 且其 UTF-8 字节区间 `[b0, b1)` 与 `raw_query.encode("utf-8")[b0:b1]` 逐字节相等。

### 1.2 持证权限与半开 UTC 窗口 (`license_acl_pruner`)
- 持证等级序：`JUNIOR_TECH (1) < INTERMEDIATE_TECH (2) < SENIOR_TECH (3) < SAFETY_DIRECTOR (4)`。
- 所有时间字段统一解析为 UTC 纪元秒。有效区间判定严格遵循半开集合 `[start_epoch, end_epoch)`：
  - `query_epoch == start_epoch` 判定为有效；
  - `query_epoch >= end_epoch` 判定为过期（`CERT_EXPIRED` 或 `CLAUSE_WINDOW_EXPIRED`）。
- 重叠检测：同一子系统内两策略窗满足 `start_b < end_a`（在按 `start` 排序后）判定为重叠（`ACL_POLICY_WINDOW_OVERLAP`）；首尾相接 `start_b == end_a` 不误报重叠。

### 1.3 修订图与状态阻断 (`ropeway_rev_resolver`)
- 修订关系边：`older_clause -> newer_clause`（由 `newer.supersedes` 推导）。
- 采用迭代 Tarjan 算法识别全部大小 `> 1` 的强连通分量及自环节点。
  - `strict_cycles=True` 时抛出 `RevisionCycleError` 并携带完整环路径。
  - `strict_cycles=False` 时按 `(updated_at_utc, src_clause_id, dst_clause_id)` 字典序断开最旧边生成确定性 DAG。
- 所有 `status == "REVOKED"`、`status == "SUPERSEDED"` 或存在出边指向活跃新条文的旧条文全部进入 `blocked_clauses`，禁止参与后续召回与引用。

### 1.4 对话规程清单与重叠裁决 (`authz_catalog`)
- 裁决策略标识固定为 `RESTRICTION_UNION_SCOPED_ELEVATION_V1`，核心对象：
  - `CredentialStatusSnapshot`：本次裁决实际使用的持证状态戳，含 `status_code`（复用 1.2 码表）、`credential_fingerprint`（对 tech_id/cert_no/role_level/双签注/有效期/suspended 的 SHA-256）、`credential_generation`（权威状态世代，初始 0/登记后从 1 起，每次实质变更 +1）、`effective_role_level/rank`（基础等级与活跃提级取 max）。
  - `TemporaryElevationGrant`（临时提级单）：`[effective_from, effective_until)` 严格半开；仅在 `grant.tech_id` 匹配、`status=="ACTIVE"`、且条款子系统/站点/`clause_ids` 落入授权 scope 时，把技师**有效角色秩**提升到 `elevated_role`；不改变签注集合，不能复活过期/停权证件。
  - `LegacyRuleLayer`（新版过渡期旧规则层）：在 `[overlap_from, overlap_until)` 内生效，携带旧版 `policy_windows` 与 `clause_min_roles`（旧版条款角色下限）。
- 逐条款裁决顺序与合并规则：
  1. 证件硬门禁：`validate_credential` 失败即全条款拒绝，原因码为 `CERT_EXPIRED`/`CERT_SUSPENDED`/`CERT_NOT_YET_VALID` 等，任何 grant 不得覆盖；
  2. 条款自身 `[effective_from, effective_until)` 窗口（`CLAUSE_WINDOW_EXPIRED`）；
  3. 站点与子系统签注硬门禁（`STATION_SCOPE_DENIED` / `SUBSYSTEM_ENDORSEMENT_MISSING`，只认当前持证签注，提级不补签注）；
  4. 角色要求 = 条款 `min_role` + 全部活跃常规窗 + 全部活跃旧规则层（窗内角色与旧条款下限）的**最大秩并集**；技师有效角色 = 基础角色与全部命中 scope 的活跃 grant 角色的最大秩；
  5. 秩不足时，若决定性限制来自旧规则层，原因码为 `LEGACY_RULE_OVERLAP_RESTRICTION` 并记录 `blocking_layer_id`，否则 `ROLE_LEVEL_INSUFFICIENT`；放行原因码为 `ALLOWED_BY_BASE_CREDENTIAL` 或 `ALLOWED_VIA_TEMPORARY_ELEVATION`。
- 重叠诊断：提级窗与任一同时生效限制窗（常规/旧版）在同子系统区间相交（`max(start) < min(end)`）产出 `TEMP_ELEVATION_VS_REGULAR_RULE`（裁决动作为 `SCOPED_ROLE_MAX_MERGE`）；每个活跃旧规则层产出 `NEW_EDITION_VS_LEGACY_RULE`（`RESTRICTION_ROLE_MAX_UNION`）。首尾相接不构成重叠。
- 缓存键绑定 `config_hash + edition_id + tech_id + station_id + query_epoch + credential_fingerprint + credential_generation + 全部窗/grant/旧层/条款内容`；`invalidate_edition` 清空裁决缓存，并由 `LicenseAclPruner` 的失效监听器扇出（vault 广播目标仍为原三个模块，契约不变）；`invalidate_technician` 按 tech_id 清除。
- 旧结果复验 `revalidate_release(IssuedRelease)`：`IssuedRelease` 携带 `config_hash`、`credential_fingerprint`、`credential_generation`、`eligible_clause_ids`、`station_id`。
  - 当前证件失效 → `releasable=false`、`reason_code=OLD_RESULT_BLOCKED_CREDENTIAL_STATE`（旧检索结果一律不得再放行）；
  - `current_config_hash != release.config_hash`（发版岗位规则更新）→ `releasable=false`、`reason_code=OLD_AUTHZ_DECISION_INVALIDATED_BY_RELEASE`；
  - 否则用当前状态对原候选逐条重新裁决：降级/撤签注导致失权的条款进入 `blocked_clause_ids`，其余进入 `authorized_clause_ids`，`reason_code=RELEASE_REVALIDATED_FILTERED`（有过滤）或 `RELEASE_REVALIDATED_OK`；无条款内容且指纹/世代变化时保守整单拒绝 `AUTHZ_GENERATION_STALE`。
- `POST /api/acl/catalog` 响应（`RegulationCatalog.to_dict()`）包含 `credential_status`、`catalog`（仅可查条目）、`all_entries`/`decisions`（全量裁决留痕）、`overlap_diagnostics`、`summary` 与 `release_receipt`；`/api/rag/ask` 响应额外内嵌 `regulation_catalog`，且检索候选池以裁决后的 `eligible_clause_ids` 为准（无额外层时与 `license_acl_pruner` 结果逐集合相等）。

## 2. 核心数学公式与数值容限

### 2.1 多路尺度不变 RRF 融合 (`cable_clause_fuser`)
- 工况特征向量缩放投影：
  $$v = \left(\frac{\text{wind}}{25},\ \frac{T + 30}{60},\ \text{load\_ratio},\ \text{icing\_risk},\ \frac{\text{altitude}}{4500}\right)$$
- 通道独立排名后计算倒数秩融合与温和 IPS 纠偏：
  $$\text{RRF}(d) = \left(\frac{w_{\text{bm25}}}{k + r_{\text{bm25}}(d)} + \frac{w_{\text{cond}}}{k + r_{\text{cond}}(d)}\right) \cdot \left(1 + 0.02 \cdot (\min(2.5, \text{pos}^\gamma) - 1)\right)$$
- 尺度不变性约束：对任意常数 $\alpha > 0,\ \beta > 0$，将 BM25 分数乘以 $\alpha$ 或将余弦相似度乘以 $\beta$ 后，候选排名序列保持完全一致。

### 2.2 温度缩放与 Helmholtz 自由能 OOD 判定 (`lift_ground_check`)
- 平移温度缩放 Softmax（防上溢）：
  $$p_k = \frac{\exp((z_k - \max_j z_j)/T)}{\sum_j \exp((z_j - \max_i z_i)/T)},\quad T > 0$$
- Helmholtz 自由能：
  $$E(z; T) = -T \cdot \left(\frac{\max_j z_j}{T} + \log \sum_k \exp\left(\frac{z_k - \max_j z_j}{T}\right)\right)$$
- 拒答条件：`E(z; T) > ood_free_energy_threshold` 或 `domain_term_hits < min_domain_token_hits` 时输出 `decision_status="REFUSED"`、`reason_code="OOD_NON_ROPEWAY_QUERY"`。

## 3. 退化原因码表
| 原因码 | 触发模块 | 语义 |
|---|---|---|
| `CERT_EXPIRED` | `license_acl_pruner` | 当前 UTC 时间已到达或超过持证 `valid_until`（半开上界） |
| `ROLE_LEVEL_INSUFFICIENT` | `license_acl_pruner` | 技师持证等级低于条文或有效策略窗要求 |
| `ACL_POLICY_WINDOW_OVERLAP` | `license_acl_pruner` | 同子系统存在交叠的半开生效策略窗 |
| `BLOCKED_REVOKED_CLAUSE` | `ropeway_rev_resolver` | 条文处于已废止状态，禁止召回与引用 |
| `EMPTY_ELIGIBLE_POOL` | `cable_clause_fuser` | ACL 与版本过滤后无合法条文可供检索 |
| `OOD_NON_ROPEWAY_QUERY` | `lift_ground_check` | Helmholtz 自由能超阈值或缺少索道域词项 |
| `STALE_VERSION_CONFLICT` | `ropeway_edition_vault` | 乐观锁 `expected_version` 与当前激活版本不一致 |
| `EMPTY_RELEVANT_SET` | `lift_rag_eval` | 评测样本无正例标注（如拒答/越权用例），跳过 Recall 分母除零 |
| `ALLOWED_VIA_TEMPORARY_ELEVATION` | `authz_catalog` | 条款在有效临时提级授权 scope 与时间窗内，凭提级角色放行抢修 |
| `LEGACY_RULE_OVERLAP_RESTRICTION` | `authz_catalog` | 新版已放宽但过渡重叠期旧版规则层仍要求更高角色，系统按限制并集拒绝 |
| `AUTHORITY_OVERLAP_ADJUDICATED` | `authz_catalog` | 提级/常规或新版/旧规则重叠已由确定性裁决器合并并留痕 |
| `OLD_RESULT_BLOCKED_CREDENTIAL_STATE` | `authz_catalog` | 旧检索结果复验时证件到期或技师停权，整单不得放行 |
| `OLD_AUTHZ_DECISION_INVALIDATED_BY_RELEASE` | `authz_catalog` | 发版导致 `config_hash`/岗位规则变化，旧权限裁决与放行回执立即失效 |
| `AUTHZ_GENERATION_STALE` | `authz_catalog` | 技师状态世代/指纹已变且无法逐条重裁，保守拒绝旧结果 |
| `RELEASE_REVALIDATED_FILTERED` | `authz_catalog` | 旧结果复验通过硬门禁，但降级/撤签注使部分条款失权，已逐条过滤 |
