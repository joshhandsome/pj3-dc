# 雙 PDU Session 實作與驗證

這是課程的雙 Session／雙 RAN 模擬，不是完整的標準 NR-DC 無線協定實作。
課程來源：https://cndi-free5gc.github.io/doc-project/pj3/

## Review 順序

| 部分 | 內容 |
| --- | --- |
| 1：`4608b12` | UE Session context、第二個 ID 與設定欄位 |
| 2：`9a5b531` | UE 依序送出 Session 4、5 的建立請求 |
| 3：`49d2597` | gNB 按 Session 保存 TEID、完成通知 |
| 4：`94ae39d` | NGAP Session ID 對應、逐筆處理與回覆 |
| 5：`7328a65` | 雙 TUN、雙 UDP socket、Session 對應的資料面查表 |
| 6：`7bff443` | Session 5 的上下行由 secondary RAN 處理 |
| 7：本次提交 | 路由、確認初始化、逾時、資源清理、驗證說明 |

使用者閱讀進度另記於 [REVIEW_PROGRESS.md](REVIEW_PROGRESS.md)，實作進度不代表已 review。

## 資料路徑

Session ID 固定為 4、5。第一個 UE 使用 `ueTun0`、`ueTun1`；第二個 UE 使用
`ueTun2`、`ueTun3`，避免多 UE 的名稱碰撞。兩個 Session 共用 UE 註冊、NAS
security context 與控制面 TCP 連線，IP、TUN、資料面 UDP socket 則獨立。

| 模式 | Session 4 | Session 5 |
| --- | --- | --- |
| `staticNrdc=false`、`nrdc.enable=false` | master IP / `ranDataPlanePort` | master IP / `ranDataPlanePort2` |
| `staticNrdc=true`、`nrdc.enable=true` | master IP / `ranDataPlanePort` | `nrdc.dcRanDataPlane.ip` / `port` |

DC 模式下，master 透過專案自訂 Xn 協定轉送 Session 5 的 NGAP setup 資訊。
secondary 取出普通 `ULNGUUPTNLInformation` 的 TEID，並分配自己的 DL TEID。
master 在 Session 5 回覆的主要 `DLQosFlowPerTNLInformation` 填入 secondary 的
N3 IP／TEID；不再把它當成 Session 4 的 additional tunnel。

`specifiedFlow` 仍保留 NAS QoS rules 解析結果，但不再決定封包要走哪個 RAN：
封包從哪一張 TUN 進來，就走該 Session 的 socket。Session 4、5 的資料不混用。

## 初始化、路由與清理

- UE 資料面初始化帶 IMSI＋Session ID，gNB 完成綁定後回覆確認；UE 最多等待三次。
- gNB 以 `(IMSI, Session ID)` 找 Session，以 `(本地 UDP listener, UE UDP 位址)`
  找上行 Session，以 DL TEID 找下行 Session；回傳資料使用當初綁定的 listener。
- 每張 TUN 設定獨立的來源路由表及 rule，也加入較高 metric 的主表 default route，
  供 `ping -I <TUN>` 使用。路由表編號為 `100000 + interface index`。
- 停止 UE 時取消讀寫工作、刪除該 TUN 的來源路由規則／表，再關閉 socket 和 TUN。
  不關閉仍可能被讀取工作寫入的 packet channels。
- gNB 的建立結果只能完成一次；setup 等待有 15 秒逾時與取消分支。
- UE 離線後，master 通知 secondary 釋放 Session 5，移除對應查表並歸還 secondary
  自己分配的 TEID。master 不會把 remote TEID 歸還給自己的分配器。
- Xn 使用長度前綴與完整讀取，避免假設一次 TCP Read 就是一整份訊息；交換有逾時。
- 動態 NR-DC 切換 API 回覆 409。此作業採啟動時的靜態設定；切換模式請停止 UE，
  修改 master／UE 的設定後重新啟動。

## Ubuntu 驗證

以下從專案根目錄執行。需要 Go、golangci-lint、Docker Engine／Compose、make、
curl、jq、yq、python3；整合環境需支援 SCTP 與 TUN。測試腳本會建立及刪除課程
container／subscriber，應在此專題的測試環境執行。

```bash
make build
make test
make lint
make image
bash test/grade.sh
```

沿用原有 `test/grade.sh`，沒有改評分內容，也沒有新增測試檔。腳本依序驗證
同 RAN 雙 Session 與 DC 模式，並檢查兩張 TUN 的 ping 和 UPF／UE pcap。

人工檢查：

- `ueTun0`、`ueTun1` 都有 IPv4，且兩者不同。
- `ping -I ueTun0 1.1.1.1` 與 `ping -I ueTun1 1.1.1.1` 都收到回覆。
- 非 DC 模式：兩個 Session 的 GTP-U 都經過 master 的 N3 IP。
- DC 模式：Session 4 經 master、Session 5 經 secondary，上下行都符合。
- 停止並重啟 UE，沒有遺留的 TUN、來源路由或重複 Session 錯誤。

## 本次環境的驗證限制

開發環境是 Windows。Linux 交叉編譯與測試編譯不代表已在 Linux 執行測試。
Docker Linux engine 未啟動，因此尚未執行 image build、課程整合測試與 pcap 驗證。
本機沒有 golangci-lint，仍須在 Ubuntu 執行 `make lint`。
目前沒有課程測試分數或端到端成功截圖，不能以編譯結果替代這些證據。

### Verification results (2026-12-01)

- PASS: Linux-target `go build ./...` and `go vet ./...`.
- PASS: compilation of all existing Linux test packages (not execution).
- PASS: existing NGAP builder tests executed on Windows.
- BLOCKED: Windows model test execution by Application Control.
- NOT RUN: Docker image build, course integration tests and pcap validation; Docker Linux engine is unavailable.
- NOT RUN: golangci-lint; it is not installed.