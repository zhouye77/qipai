# 棋牌合集（测试版）

A 区棋牌休闲 + B 区反赌主题的纯静态网页游戏合集，虚拟币、无充值、无提现。

## 前端

- `index.html`：游戏本体（静态单文件），部署在 GitHub Pages。
- 已去掉卡密密钥与本地验码：兑换改为调后端 `POST /api/redeem`。
- 前端常量 `QIPAI_API_BASE` 目前为空（后端地址未定），填入后端地址后兑换走服务端验码；留空时点兑换会提示“兑换服务正在迁移，稍后再试”，其他玩法不受影响。

## 后端

- `server.js`：兑换后端，Node 只用内置 `http`，不装依赖。
  - `GET /health` → `{ok:true}`
  - `POST /api/redeem {code, device}`：验签名、查过期、查设备绑定、查服务端账本 → `{ok:true, coins}` 或 `{ok:false, reason}`
  - `POST /api/issue {coins, type, times, expiry, device, admin}`：发码，需管理口令（环境变量 `QIPAI_ADMIN`，未设时拒绝）
  - 账本 `ledger.json`：服务端兑换次数记录，只留本地运行，不提交。
- 加密方式与旧生成器同一套（RC4 + Base32 + FNV-1a、同一密钥），密钥只在后端；已发未兑的旧码在新后端上照常能兑。
- 注意：通用码次数现在是**服务端全局上限**（以前是每台设备各计次数）。

## 重要：GitHub Pages 跑不了后端

GitHub Pages 只跑静态前端，跑不了 Node 后端。`server.js` 放进这个仓库只是存放代码，兑换接口要真跑起来，还得接一个能跑 Node 的托管（Render / Railway 免费层，或自己的服务器）。

- 仓库里有 `render.yaml`：Render 上新建 Web Service、选这个仓库就能部署（记得在 Render 里设置 `QIPAI_ADMIN` 环境变量）。
- Render 免费层磁盘不持久，重启/重新部署后 `ledger.json` 会丢（兑换次数清零）；正式用要接数据库或持久盘。
- 后端托管定下来后，把地址填进 `index.html` 的 `QIPAI_API_BASE`，再重新部署前端。

## 换域名提醒

新旧域名 `localStorage` 不互通：新站默认 200 币，旧存档可用游戏内导出/导入搬过去；设备码会变，绑定码需重发，通用码不受影响。
