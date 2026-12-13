# 构建来源证明的复核（PROVENANCE-CHECK）

> **本文件不是承诺件。** 它不在 `PUBLISHED_SHA256SUMS.txt` 的 74 个受钉文件里，
> 因此可以随时更新而不触发新一次发布。承诺件（`attest/`、`index.json`、`PUBLICATION.json`、
> `certificate.html`、`README.md` 等）改动一次就要重跑 `scripts/publish_snapshot.py` 的完整仪式，
> 那条规矩不变。

## 为什么是单独一个文件

`README.md` 本身就在 `PUBLISHED_SHA256SUMS.txt` 里（sha256 受钉）。改它 `scripts/selfcheck.py`
会立刻报 `RESULT: FAILED / - changed: README.md`，这是设计如此——已发布承诺不得改动后重新发布。
所以复核口径写在不受钉的这里，等下一次正式发布再并回 README。

## 复核器

[`AITB-Bench/aitb-bench` → `tools/slsa-verify/`](https://github.com/AITB-Bench/aitb-bench/tree/main/tools/slsa-verify)
——只依赖 Python 标准库 + `cryptography`，不需要 GitHub 账号，钉住信任根后可离线跑。

```bash
python verify_provenance.py --file uibc-ip-standing.zip \
  --repo zhaoxinghua09-cell/uibc-ip-standing --bundle uibc-ip-standing.attestations.json \
  --root-cache trusted_root.json --expect-commit <40-hex> --expect-source-ref refs/heads/main
```

## 三点必须写明，否则会被读成比实际更强的结论

1. **ref 与 commit 是两件事。** 本仓 `evidence-20261127b` 的 tag 指向 `a45df6a`，而 bundle 断言的
   ref 是 `refs/heads/main`。**能站住的说法是「归档来自 commit `a45df6a`」，不是「推送 tag 触发了构建」。**
   期望 tag ref 的复核会失败，这是设计如此，不是 bug。
   （同一模式在 `LGD-Eval/evaluation-protocol` 上已用 `gh attestation verify --source-ref` 实测复现：
   `Error: expected SourceRepositoryRef to be refs/tags/evidence-20261127b, got refs/heads/main`。）
2. **发布时刻只作内部一致性检查**，不是安全边界。发布方自己选的时间，绑不住任何对方也能选的东西；
   真正把文件绑到 statement 上的是 subject digest。验证器把这项标成 `is_security_boundary: false`。
3. **VSA 与 transparency-log witness cosigning 明确不做。** 同工作流签的 VSA 是发布方自证自；
   单一签名 checkpoint + 包含证明回答的是「在那棵它签过的树里」，不是「只有一棵树」。
   两项都打在验证器的 `excluded_checks` 里——**没做的检查会在输出里列名，沉默不等于通过**。

口径依据：[slsa-framework/slsa#1697](https://github.com/slsa-framework/slsa/discussions/1697)
已接受的答复（2026-12-13）。
