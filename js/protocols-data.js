/* ==========================================================================
   通信・ネットワークプロトコル視覚化図鑑（Network Protocol Atlas）
   プロトコル定義データ（8大プロトコル・全60ステップ・階層ガイド・10問クイズ）
   ========================================================================== */
(function (global) {
  "use strict";

  const PROTOCOLS = [
    /* ======================================================================
       1. DNS 名前解決
       ====================================================================== */
    {
      id: "dns",
      category: "basic",
      categoryLabel: "名前解決・基本",
      name: "DNS 名前解決",
      shortName: "DNS 解決",
      subtitle: "ドメイン名からIPアドレスを階層的に探索する仕組み",
      rfc: "RFC 1035 / RFC 8484 (DoH)",
      layersTag: ["L7 DNS", "L4 UDP/53"],
      transport: "UDP 53 (DoHはTCP 443)",
      port: "53 / 853 / 443",
      encryptionSummary: "標準DNSは平文。DoH/DoTでクライアント〜リゾルバ間をTLS暗号化",
      routingSummary: "再帰問い合わせと反復問い合わせで階層サーバを順に辿る",
      rttCost: "キャッシュヒット時 0〜1 RTT / 非キャッシュ時 3〜4 RTT",
      badges: [
        { text: "階層探索", tone: "rt" },
        { text: "DoH暗号化比較", tone: "enc" }
      ],
      nodes: [
        { id: "client", x: 96, y: 170, title: "PC / ブラウザ", ip: "192.168.1.10", icon: "laptop" },
        { id: "resolver", x: 340, y: 170, title: "キャッシュDNS", ip: "8.8.8.8:53", icon: "dns" },
        { id: "root", x: 640, y: 66, title: "ルートDNS (.)", ip: "198.41.0.4", icon: "globe" },
        { id: "tld", x: 640, y: 170, title: "TLD DNS (.com)", ip: "192.5.6.30", icon: "globe" },
        { id: "auth", x: 640, y: 274, title: "権威DNS (example.com)", ip: "199.43.135.53", icon: "server" },
        { id: "web", x: 838, y: 274, title: "Webサーバ", ip: "93.184.216.34", icon: "server" }
      ],
      links: [
        { from: "client", to: "resolver", label: "再帰クエリ / DoH" },
        { from: "resolver", to: "root", label: "反復①" },
        { from: "resolver", to: "tld", label: "反復②" },
        { from: "resolver", to: "auth", label: "反復③" },
        { from: "auth", to: "web", label: "Aレコード紐付け", dashed: true }
      ],
      steps: [
        {
          shortLabel: "再帰クエリ",
          title: "クライアントがキャッシュDNSへ「再帰問い合わせ」を送信",
          mode: "plain",
          modeLabel: "🔓 平文 (UDP/53)",
          description:
            "ブラウザに https://example.com と入力すると、OSのスタブリゾルバはローカルキャッシュを確認後、キャッシュDNS（フルサービスリゾルバ）へ「example.com の Aレコード（IPv4）を教えて」と問い合わせます。",
          insightTitle: "暗号化ポイント：標準DNSは通信路上で丸見え",
          insight:
            "従来のUDP/53番ポートを使うDNSは平文のため、公衆Wi-Fi管理者やISPに「どのドメインにアクセスしようとしているか」が見えます。DoH（DNS over HTTPS）やDoT（DNS over TLS）を有効にすると、この区間がTLSで暗号化されます。",
          packets: [{ from: "client", to: "resolver", label: "DNS Query: example.com?", style: "plain" }],
          activeNodes: ["client", "resolver"],
          nodeStates: {
            client: { text: "キャッシュミス → 照会", tone: "plain" },
            resolver: { text: "キャッシュ検索中…", tone: "route" }
          },
          wiretap: {
            exposed: true,
            summary: "盗聴者から丸見え: UDP:53 Query A example.com (TxID=0x4a2f, RD=1)"
          },
          layers: [
            { layer: "L3", name: "IPv4", fields: [{ k: "Src → Dst", v: "192.168.1.10 → 8.8.8.8" }, { k: "Protocol", v: "17 (UDP)" }] },
            { layer: "L4", name: "UDP", fields: [{ k: "Src → Dst Port", v: "54321 → 53" }, { k: "Length", v: "37 bytes" }] },
            { layer: "L7", name: "DNS Query", fields: [{ k: "Flags", v: "RD=1 (再帰要求)", warn: true }, { k: "Question", v: "example.com IN A", warn: true }] }
          ],
          stateTable: {
            title: "キャッシュDNS 内部キャッシュ状態",
            headers: ["ドメイン", "レコード", "IP / 値", "TTL"],
            rows: [
              { cells: ["google.com", "A", "142.250.207.14", "240s"] },
              { cells: ["example.com", "A", "(未登録 — キャッシュミス)", "-"], highlight: "match" }
            ]
          }
        },
        {
          shortLabel: "ルート照会",
          title: "キャッシュDNSがルートDNS (.) へ「反復問い合わせ」",
          mode: "route",
          modeLabel: "🧭 反復探索①",
          description:
            "キャッシュを持っていなかったキャッシュDNSは、あらかじめ知っている13系統の「ルートDNSサーバ」の1つに対し、example.com の場所を尋ねます（RD=0：反復問い合わせ）。",
          insightTitle: "QNAME Minimization（プライバシー保護）",
          insight:
            "現代のDNSリゾルバは、ルートサーバにフルドメイン（www.secret.example.com）を送らず、最小限の「.com」だけを尋ねる QNAME最小化（RFC 9156）を実装して情報漏洩を減らしています。",
          packets: [{ from: "resolver", to: "root", label: "Query: .com NS?", style: "route" }],
          activeNodes: ["resolver", "root"],
          nodeStates: {
            resolver: { text: "ルートへ反復照会", tone: "route" },
            root: { text: ".com 担当を検索", tone: "route" }
          },
          wiretap: {
            exposed: true,
            summary: "平文 UDP:53 — Query NS .com (QNAME最小化によりサブドメインは秘匿)"
          },
          layers: [
            { layer: "L3", name: "IPv4", fields: [{ k: "Src → Dst", v: "8.8.8.8 → 198.41.0.4 (a.root-servers.net)" }] },
            { layer: "L4", name: "UDP", fields: [{ k: "Src → Dst Port", v: "49182 → 53" }] },
            { layer: "L7", name: "DNS Query", fields: [{ k: "Flags", v: "RD=0 (反復)" }, { k: "Question", v: "com IN NS", diff: true }] }
          ]
        },
        {
          shortLabel: "TLD紹介",
          title: "ルートDNSが .com TLDサーバのIPを返却（Referral）",
          mode: "route",
          modeLabel: "🧭 委任応答",
          description:
            "ルートDNSは最終IPを知りませんが、「.com ドメインは TLD DNSサーバ（192.5.6.30 等）が管轄しているよ」という委任情報（NSレコード＋グルーレコード）を返します。",
          insightTitle: "DNSは巨大な分散ツリー構造",
          insight:
            "単一のサーバが世界中の全ドメインを管理するのではなく、「.」→「.com」→「example.com」と権限を委任することで、地球規模の可用性とスケーラビリティを実現しています。",
          packets: [{ from: "root", to: "resolver", label: "Referral: .com → 192.5.6.30", style: "route" }],
          activeNodes: ["root", "resolver"],
          nodeStates: {
            root: { text: ".com TLDを紹介", tone: "route" },
            resolver: { text: "次はTLDへ照会", tone: "route" }
          },
          wiretap: {
            exposed: true,
            summary: "平文応答: Authority a.gtld-servers.net / Glue 192.5.6.30"
          },
          layers: [
            { layer: "L3", name: "IPv4", fields: [{ k: "Src → Dst", v: "198.41.0.4 → 8.8.8.8" }] },
            { layer: "L7", name: "DNS Referral", fields: [{ k: "Authority", v: "com. NS a.gtld-servers.net.", diff: true }, { k: "Additional", v: "a.gtld-servers.net. A 192.5.6.30", diff: true }] }
          ]
        },
        {
          shortLabel: "TLD照会",
          title: "キャッシュDNSが .com TLDサーバへ問い合わせ",
          mode: "route",
          modeLabel: "🧭 反復探索②",
          description:
            "紹介された .com TLDサーバに対して「example.com を管理している権威DNSはどこ？」と尋ねます。",
          insightTitle: "レジストラとNSレコード",
          insight:
            "ドメイン取得サービス（レジストラ）で設定したネームサーバ情報が、この .com TLDサーバに登録されています。",
          packets: [{ from: "resolver", to: "tld", label: "Query: example.com NS?", style: "route" }],
          activeNodes: ["resolver", "tld"],
          nodeStates: {
            resolver: { text: "TLDへ反復照会", tone: "route" },
            tld: { text: "権威NSを検索中", tone: "route" }
          },
          wiretap: {
            exposed: true,
            summary: "平文 UDP:53 — Query NS example.com"
          },
          layers: [
            { layer: "L3", name: "IPv4", fields: [{ k: "Src → Dst", v: "8.8.8.8 → 192.5.6.30" }] },
            { layer: "L7", name: "DNS Query", fields: [{ k: "Question", v: "example.com IN NS", diff: true }] }
          ]
        },
        {
          shortLabel: "権威DNS紹介",
          title: "TLDサーバが example.com の権威DNSを返却",
          mode: "route",
          modeLabel: "🧭 委任応答",
          description:
            ".com TLDサーバは「example.com の正式な答えは権威DNS（a.iana-servers.net / 199.43.135.53）が持っている」と返答します。",
          insightTitle: "DNSSECによる改ざん検証",
          insight:
            "DNSSECが有効なドメインでは、この委任時にDSレコード（公開鍵のハッシュ）が返され、権威DNSからの応答が本物であるかを暗号署名で検証できます。",
          packets: [{ from: "tld", to: "resolver", label: "Referral: 199.43.135.53", style: "route" }],
          activeNodes: ["tld", "resolver"],
          nodeStates: {
            tld: { text: "権威DNSを紹介", tone: "route" },
            resolver: { text: "権威DNSへ照会へ", tone: "route" }
          },
          wiretap: {
            exposed: true,
            summary: "平文応答: example.com NS a.iana-servers.net (199.43.135.53)"
          },
          layers: [
            { layer: "L3", name: "IPv4", fields: [{ k: "Src → Dst", v: "192.5.6.30 → 8.8.8.8" }] },
            { layer: "L7", name: "DNS Referral", fields: [{ k: "Authority", v: "example.com. NS a.iana-servers.net.", diff: true }, { k: "Glue IP", v: "199.43.135.53", diff: true }] }
          ]
        },
        {
          shortLabel: "権威へ照会",
          title: "キャッシュDNSが権威DNSへ最終IPを問い合わせ",
          mode: "route",
          modeLabel: "🧭 反復探索③",
          description:
            "いよいよ example.com の正式なゾーンファイルを持つ権威DNSへ、Aレコード（IPv4アドレス）を問い合わせます。",
          insightTitle: "権威応答（AAフラグ）",
          insight:
            "権威DNSからの回答には AA=1（Authoritative Answer：権威ある回答）フラグが立ち、キャッシュではなく一次情報であることが示されます。",
          packets: [{ from: "resolver", to: "auth", label: "Query: example.com A?", style: "route" }],
          activeNodes: ["resolver", "auth"],
          nodeStates: {
            resolver: { text: "最終Aレコード要求", tone: "route" },
            auth: { text: "ゾーンファイル参照", tone: "route" }
          },
          wiretap: {
            exposed: true,
            summary: "平文 UDP:53 — Query A example.com"
          },
          layers: [
            { layer: "L3", name: "IPv4", fields: [{ k: "Src → Dst", v: "8.8.8.8 → 199.43.135.53" }] },
            { layer: "L7", name: "DNS Query", fields: [{ k: "Question", v: "example.com IN A", diff: true }] }
          ]
        },
        {
          shortLabel: "IP解決＆保存",
          title: "権威DNSが 93.184.216.34 を返却 → リゾルバがTTL分キャッシュ",
          mode: "route",
          modeLabel: "🧭 解決完了",
          description:
            "権威DNSが「example.com = 93.184.216.34（TTL 3600秒）」を返却。キャッシュDNSはこの結果をメモリに保存し、次に別のユーザーから聞かれたら0.1秒で即答できるようにします。",
          insightTitle: "TTL（Time To Live）とサーバ移行",
          insight:
            "TTLが3600秒だと最大1時間キャッシュが効き続けます。サーバ引っ越し前にTTLを60秒など短くしておくのはこのためです。",
          packets: [{ from: "auth", to: "resolver", label: "Answer: 93.184.216.34 (TTL 3600)", style: "route" }],
          activeNodes: ["auth", "resolver"],
          nodeStates: {
            auth: { text: "AA=1 で正式回答", tone: "route" },
            resolver: { text: "TTL=3600s 保存済", tone: "enc" }
          },
          wiretap: {
            exposed: true,
            summary: "平文応答: example.com IN A 93.184.216.34 (TTL=3600, AA=1)"
          },
          layers: [
            { layer: "L3", name: "IPv4", fields: [{ k: "Src → Dst", v: "199.43.135.53 → 8.8.8.8" }] },
            { layer: "L7", name: "DNS Answer", fields: [{ k: "Flags", v: "QR=1, AA=1 (権威回答)" }, { k: "Answer", v: "example.com → 93.184.216.34", diff: true }, { k: "TTL", v: "3600 sec", diff: true }] }
          ],
          stateTable: {
            title: "キャッシュDNS 内部キャッシュ状態（更新後）",
            headers: ["ドメイン", "レコード", "IP / 値", "TTL"],
            rows: [
              { cells: ["google.com", "A", "142.250.207.14", "238s"] },
              { cells: ["example.com", "A", "93.184.216.34", "3600s"], highlight: "enc" }
            ]
          }
        },
        {
          shortLabel: "結果返却(DoH)",
          title: "クライアントへIP返却（DoH有効時はこの区間がTLS暗号化）",
          mode: "encrypt",
          modeLabel: "🔒 DoHならTLS暗号化",
          description:
            "キャッシュDNSがクライアントへ「93.184.216.34」を返却します。ここでDoH（HTTPS/443）を使っている場合、クライアント〜キャッシュDNS間のDNSクエリと応答はTLS 1.3で暗号化され、Wi-Fi上の盗聴やDNS改ざんを防ぎます。",
          insightTitle: "次のステップ：いよいよTCP接続へ",
          insight:
            "宛先IPアドレス 93.184.216.34 が判明したことで、ブラウザは初めてWebサーバに対して TCP 3ウェイハンドシェイクを開始できます。",
          tunnels: [{ from: "client", to: "resolver", label: "DoH (TLS 1.3 暗号化)" }],
          packets: [{ from: "resolver", to: "client", label: "🔒 93.184.216.34", style: "encrypt" }],
          activeNodes: ["resolver", "client", "web"],
          nodeStates: {
            client: { text: "IP確定: 93.184.216.34", tone: "enc" },
            resolver: { text: "DoH/TLSで安全返却", tone: "enc" },
            web: { text: "接続待機 (Port 443)", tone: "route" }
          },
          wiretap: {
            exposed: false,
            summary: "DoH (HTTPS/443) 有効時: 盗聴者からは暗号化データにしか見えず、アクセス先ドメイン名が秘匿されます。"
          },
          layers: [
            { layer: "L4", name: "TCP (DoH)", fields: [{ k: "Src → Dst Port", v: "443 → 55102 (HTTPS)" }] },
            {
              layer: "L7",
              name: "TLS 1.3 / DNS-over-HTTPS",
              encrypted: true,
              fields: [
                { k: "Cipher", v: "TLS_AES_256_GCM_SHA384", cipher: true },
                { k: "Wire Data", v: "0x17 03 03 00 4a 8f c1 29 7b ...", cipher: true, decrypted: "DNS Response: example.com → 93.184.216.34 (TTL 3600)" }
              ]
            }
          ]
        }
      ]
    },

    /* ======================================================================
       2. TCP 3ウェイハンドシェイク＆データ転送・切断
       ====================================================================== */
    {
      id: "tcp",
      category: "basic",
      categoryLabel: "名前解決・基本",
      name: "TCP ハンドシェイク＆制御",
      shortName: "TCP 3-Way",
      subtitle: "信頼性のある接続確立（SYN/ACK）・順序保証・4ウェイ切断",
      rfc: "RFC 9293",
      layersTag: ["L4 TCP", "L3 IP"],
      transport: "TCP (コネクション型)",
      port: "任意 (例: 80 / 443 / 22)",
      encryptionSummary: "TCP自体は暗号化しない（上位のTLSが暗号化を担当）",
      routingSummary: "IP層に配送を委ね、エンドツーエンドで順序・再送・輻輳制御",
      rttCost: "確立に 1 RTT（切断に 1〜1.5 RTT）",
      badges: [
        { text: "SEQ/ACK制御", tone: "rt" },
        { text: "状態遷移", tone: "rt" }
      ],
      nodes: [
        { id: "client", x: 160, y: 170, title: "クライアント", ip: "192.168.1.10:51420", icon: "laptop" },
        { id: "net", x: 460, y: 170, title: "インターネット網", ip: "IP ルーティング経路", icon: "router" },
        { id: "server", x: 760, y: 170, title: "Web サーバ", ip: "93.184.216.34:443", icon: "server" }
      ],
      links: [
        { from: "client", to: "net", label: "LAN / ISP" },
        { from: "net", to: "server", label: "Backbone" }
      ],
      steps: [
        {
          shortLabel: "1. SYN",
          title: "クライアント → サーバ：SYN（接続要求）送信",
          mode: "plain",
          modeLabel: "🔓 ハンドシェイク 1/3",
          description:
            "クライアントはランダムな初期シーケンス番号（ISN = 1000）を生成し、SYNフラグを立てたセグメントを送信します。クライアントの状態は CLOSED から SYN_SENT に遷移します。",
          insightTitle: "なぜ初期シーケンス番号（ISN）をランダムにするのか？",
          insight:
            "ISNが予測可能だと、攻撃者がIPを偽装してTCPセッションを乗っ取る（TCPシーケンス予測攻撃）リスクがあるため、現代のOSは暗号論的に安全な乱数でISNを生成します。",
          packets: [
            { from: "client", to: "net", label: "SYN seq=1000", style: "plain" },
            { from: "net", to: "server", label: "SYN seq=1000", style: "plain", delay: 0.45 }
          ],
          activeNodes: ["client", "server"],
          nodeStates: {
            client: { text: "SYN_SENT", tone: "plain" },
            net: { text: "L3 転送 (中身は不干渉)", tone: "route" },
            server: { text: "LISTEN", tone: "route" }
          },
          wiretap: {
            exposed: true,
            summary: "平文 TCPヘッダ: Flags=[SYN] Seq=1000 Win=65535 MSS=1460"
          },
          layers: [
            { layer: "L3", name: "IPv4", fields: [{ k: "Src → Dst", v: "192.168.1.10 → 93.184.216.34" }] },
            {
              layer: "L4",
              name: "TCP Header",
              changed: true,
              fields: [
                { k: "Flags", v: "SYN=1, ACK=0", diff: true },
                { k: "Seq Number", v: "1000 (ISN)", diff: true },
                { k: "Ack Number", v: "0" },
                { k: "Window / MSS", v: "Win=65535 / MSS=1460 bytes" }
              ]
            }
          ],
          stateTable: {
            title: "TCP 状態＆シーケンス番号台帳",
            headers: ["ノード", "TCP状態", "送信SEQ", "期待ACK"],
            rows: [
              { cells: ["Client", "SYN_SENT", "1000", "-"], highlight: "match" },
              { cells: ["Server", "LISTEN", "-", "-"] }
            ]
          }
        },
        {
          shortLabel: "2. SYN-ACK",
          title: "サーバ → クライアント：SYN-ACK（承諾＋同期）応答",
          mode: "route",
          modeLabel: "🧭 ハンドシェイク 2/3",
          description:
            "SYNを受け取ったサーバは、自分の初期シーケンス番号（seq=5000）と、「1000を受け取ったので次は1001を待っている」という意味の ack=1001 を返します。",
          insightTitle: "SYNフラッド攻撃とSYN Cookie",
          insight:
            "サーバは SYN_RCVD 状態で接続情報を保持するため、大量のSYNだけを送りつけるDoS攻撃（SYNフラッド）に晒されます。対策としてメモリを消費しない SYN Cookie 技術が使われます。",
          packets: [
            { from: "server", to: "net", label: "SYN-ACK seq=5000 ack=1001", style: "route" },
            { from: "net", to: "client", label: "SYN-ACK seq=5000 ack=1001", style: "route", delay: 0.45 }
          ],
          activeNodes: ["server", "client"],
          nodeStates: {
            client: { text: "SYN_SENT → 受信", tone: "route" },
            net: { text: "IP経路で返送", tone: "route" },
            server: { text: "SYN_RCVD", tone: "plain" }
          },
          wiretap: {
            exposed: true,
            summary: "平文 TCPヘッダ: Flags=[SYN, ACK] Seq=5000 Ack=1001"
          },
          layers: [
            { layer: "L3", name: "IPv4", fields: [{ k: "Src → Dst", v: "93.184.216.34 → 192.168.1.10" }] },
            {
              layer: "L4",
              name: "TCP Header",
              changed: true,
              fields: [
                { k: "Flags", v: "SYN=1, ACK=1", diff: true },
                { k: "Seq Number", v: "5000 (Server ISN)", diff: true },
                { k: "Ack Number", v: "1001 (= 1000 + 1)", diff: true }
              ]
            }
          ],
          stateTable: {
            title: "TCP 状態＆シーケンス番号台帳",
            headers: ["ノード", "TCP状態", "送信SEQ", "期待ACK"],
            rows: [
              { cells: ["Client", "SYN_SENT", "1000", "1001"] },
              { cells: ["Server", "SYN_RCVD", "5000", "5001"], highlight: "match" }
            ]
          }
        },
        {
          shortLabel: "3. ACK確立",
          title: "クライアント → サーバ：ACK 送信 → 双方向 ESTABLISHED",
          mode: "encrypt",
          modeLabel: "✓ 接続確立 (ESTABLISHED)",
          description:
            "クライアントが ack=5001 を返すことで、双方の送受信能力とシーケンス番号の同期が完了します。これで3ウェイハンドシェイクが完了し、両端とも ESTABLISHED 状態になります。",
          insightTitle: "なぜ2回ではなく3回（3ウェイ）必要なのか？",
          insight:
            "1回目で「クライアント→サーバ」、2回目で「サーバ→クライアント」の到達を確認できますが、サーバ側が「自分のSYN-ACKがクライアントに届いた」と確信するには3回目のACKが不可欠です。",
          packets: [
            { from: "client", to: "net", label: "ACK seq=1001 ack=5001", style: "encrypt" },
            { from: "net", to: "server", label: "ACK seq=1001 ack=5001", style: "encrypt", delay: 0.45 }
          ],
          activeNodes: ["client", "server"],
          nodeStates: {
            client: { text: "ESTABLISHED", tone: "enc" },
            net: { text: "双方向通信可能", tone: "route" },
            server: { text: "ESTABLISHED", tone: "enc" }
          },
          wiretap: {
            exposed: true,
            summary: "TCP接続確立完了（この時点ではまだTLS未開始のため平文）"
          },
          layers: [
            {
              layer: "L4",
              name: "TCP Header",
              changed: true,
              fields: [
                { k: "Flags", v: "ACK=1", diff: true },
                { k: "Seq Number", v: "1001" },
                { k: "Ack Number", v: "5001 (= 5000 + 1)", diff: true }
              ]
            }
          ],
          stateTable: {
            title: "TCP 状態＆シーケンス番号台帳",
            headers: ["ノード", "TCP状態", "次のSEQ", "次のACK"],
            rows: [
              { cells: ["Client", "ESTABLISHED", "1001", "5001"], highlight: "enc" },
              { cells: ["Server", "ESTABLISHED", "5001", "1001"], highlight: "enc" }
            ]
          }
        },
        {
          shortLabel: "4. データ送信",
          title: "ペイロード送信（240 bytes）とシーケンス番号の加算",
          mode: "route",
          modeLabel: "🧭 データ転送 (PSH, ACK)",
          description:
            "クライアントが 240 バイトのデータ（例：HTTPリクエストやTLSレコード）を seq=1001 で送信します。PSHフラグにより受信側OSはバッファに溜めず即座にアプリへ渡します。",
          insightTitle: "バイト単位の番号管理でパケット順序乱れを修復",
          insight:
            "IP層ではパケットが別ルートを通って順番が入れ替わることがありますが、TCPはペイロードのバイト数をSEQ番号に足すことで、受信側が元の順序へ完全に再構築できます。",
          packets: [
            { from: "client", to: "net", label: "PSH,ACK len=240", style: "route" },
            { from: "net", to: "server", label: "PSH,ACK len=240", style: "route", delay: 0.45 }
          ],
          activeNodes: ["client", "server"],
          nodeStates: {
            client: { text: "送信中 (240B)", tone: "route" },
            server: { text: "受信＆チェックサム検証", tone: "route" }
          },
          wiretap: {
            exposed: true,
            summary: "TCP自体は暗号化しないため、HTTP(Port 80)ならペイロード平文、HTTPS(Port 443)ならTLS暗号文が載る"
          },
          layers: [
            {
              layer: "L4",
              name: "TCP Segment",
              changed: true,
              fields: [
                { k: "Flags", v: "PSH=1, ACK=1", diff: true },
                { k: "Seq / Len", v: "Seq=1001 / Payload=240 bytes", diff: true },
                { k: "Ack", v: "5001" }
              ]
            },
            { layer: "L7", name: "Payload", fields: [{ k: "Data", v: "GET /index.html HTTP/1.1 ... (240B)" }] }
          ]
        },
        {
          shortLabel: "5. 確認応答",
          title: "サーバが ACK=1241 (= 1001 + 240) で到達保証",
          mode: "route",
          modeLabel: "🧭 到達確認＆再送制御",
          description:
            "サーバは「1001番から240バイト分（〜1240）を正常受信した。次は1241を送って」と ack=1241 を返します。もし一定時間ACKが返らなければ、クライアントは自動で再送（タイムアウト再送）を行います。",
          insightTitle: "フロー制御（Window Size）と輻輳制御",
          insight:
            "受信側はヘッダの Window Size で「あと何バイト受け取れるか」を毎回通知し、相手をパンクさせないよう送信速度を動的に調整します。",
          packets: [
            { from: "server", to: "net", label: "ACK ack=1241 win=64240", style: "route" },
            { from: "net", to: "client", label: "ACK ack=1241 win=64240", style: "route", delay: 0.45 }
          ],
          activeNodes: ["server", "client"],
          nodeStates: {
            client: { text: "送信完了確認 OK", tone: "enc" },
            server: { text: "ack=1241 返送", tone: "route" }
          },
          wiretap: {
            exposed: true,
            summary: "TCP ACK: Seq=5001 Ack=1241 (1001 + 240) Window=64240"
          },
          layers: [
            {
              layer: "L4",
              name: "TCP Header",
              changed: true,
              fields: [
                { k: "Flags", v: "ACK=1" },
                { k: "Ack Number", v: "1241 (= 1001 + 240)", diff: true },
                { k: "Window Size", v: "64240 bytes (受信空き容量)", diff: true }
              ]
            }
          ]
        },
        {
          shortLabel: "6. FIN要求",
          title: "4ウェイ切断①：クライアントが FIN-ACK を送信",
          mode: "plain",
          modeLabel: "🔓 切断開始 (FIN_WAIT_1)",
          description:
            "通信を終える際、クライアントは「自分からの送信は終わり」という FIN フラグを送ります。TCPは全二重通信なので、片方向ずつ丁寧に閉じます。",
          insightTitle: "ハーフクローズ（半閉じ）",
          insight:
            "クライアントがFINを送っても、サーバからクライアント向きの未送信データが残っている場合は、サーバは引き続きデータを送り続けることができます。",
          packets: [
            { from: "client", to: "net", label: "FIN,ACK seq=1241", style: "plain" },
            { from: "net", to: "server", label: "FIN,ACK seq=1241", style: "plain", delay: 0.45 }
          ],
          activeNodes: ["client", "server"],
          nodeStates: {
            client: { text: "FIN_WAIT_1", tone: "plain" },
            server: { text: "CLOSE_WAIT", tone: "plain" }
          },
          wiretap: {
            exposed: true,
            summary: "TCP FIN: Flags=[FIN, ACK] Seq=1241 Ack=5001"
          },
          layers: [
            {
              layer: "L4",
              name: "TCP Header",
              changed: true,
              fields: [
                { k: "Flags", v: "FIN=1, ACK=1", diff: true },
                { k: "Seq / Ack", v: "Seq=1241 / Ack=5001" }
              ]
            }
          ]
        },
        {
          shortLabel: "7. サーバFIN",
          title: "4ウェイ切断②③：サーバが ACK と自身の FIN を送信",
          mode: "plain",
          modeLabel: "🔓 サーバ側終了",
          description:
            "サーバはクライアントのFINに対する ACK (ack=1242) を返し、残りの処理を終えた後にサーバ自身も FIN を送信して LAST_ACK 状態へ移行します。",
          insightTitle: "CLOSE_WAIT リークに注意",
          insight:
            "アプリ側がソケットの close() を忘れるとサーバが CLOSE_WAIT のまま溜まり続け、ファイルディスクリプタ枯渇障害の原因になります。",
          packets: [
            { from: "server", to: "net", label: "ACK + FIN seq=5001 ack=1242", style: "plain" },
            { from: "net", to: "client", label: "ACK + FIN seq=5001 ack=1242", style: "plain", delay: 0.45 }
          ],
          activeNodes: ["server", "client"],
          nodeStates: {
            client: { text: "FIN_WAIT_2 → TIME_WAIT", tone: "plain" },
            server: { text: "LAST_ACK", tone: "plain" }
          },
          wiretap: {
            exposed: true,
            summary: "TCP FIN-ACK: Flags=[FIN, ACK] Seq=5001 Ack=1242"
          },
          layers: [
            {
              layer: "L4",
              name: "TCP Header",
              changed: true,
              fields: [
                { k: "Flags", v: "FIN=1, ACK=1", diff: true },
                { k: "Seq / Ack", v: "Seq=5001 / Ack=1242", diff: true }
              ]
            }
          ]
        },
        {
          shortLabel: "8. TIME_WAIT",
          title: "4ウェイ切断④：最終 ACK 送信 → TIME_WAIT 後に完全終了",
          mode: "encrypt",
          modeLabel: "✓ 正常クローズ",
          description:
            "クライアントが最終ACK (ack=5002) を返すとサーバは即座に CLOSED になります。クライアントは「最後のACKが消えてサーバがFINを再送する可能性」に備えて 2MSL（通常60秒）だけ TIME_WAIT 状態で待機してから完全に閉じます。",
          insightTitle: "なぜ TIME_WAIT が必要なのか？",
          insight:
            "ネットワーク上に迷子になって残った古い遅延パケットが、同じポート番号を再利用した新しい接続に混入する事故を防ぐ重要な安全装置です。",
          packets: [
            { from: "client", to: "net", label: "Final ACK ack=5002", style: "encrypt" },
            { from: "net", to: "server", label: "Final ACK ack=5002", style: "encrypt", delay: 0.45 }
          ],
          activeNodes: ["client", "server"],
          nodeStates: {
            client: { text: "TIME_WAIT (2MSL)", tone: "enc" },
            server: { text: "CLOSED", tone: "enc" }
          },
          wiretap: {
            exposed: true,
            summary: "最終ACK送信完了 — TCPセッション安全終了"
          },
          layers: [
            {
              layer: "L4",
              name: "TCP Header",
              changed: true,
              fields: [
                { k: "Flags", v: "ACK=1" },
                { k: "Ack Number", v: "5002 (= 5001 + 1)", diff: true }
              ]
            }
          ]
        }
      ]
    },

    /* ======================================================================
       3. HTTPS / TLS 1.3 暗号化ハンドシェイク
       ====================================================================== */
    {
      id: "tls13",
      category: "security",
      categoryLabel: "暗号化・Web",
      name: "HTTPS / TLS 1.3 暗号化",
      shortName: "HTTPS / TLS 1.3",
      subtitle: "どこまでが平文で、どこから鍵交換・暗号化が始まるかを可視化",
      rfc: "RFC 8446",
      layersTag: ["L7 HTTP/2", "TLS 1.3", "L4 TCP/443"],
      transport: "TCP 443",
      port: "443",
      encryptionSummary: "ServerHello直後から証明書・HTTPヘッダ・本文まですべてAEAD暗号化",
      routingSummary: "IP/TCPヘッダは平文のままルータが転送し、ペイロードのみを暗号化",
      rttCost: "TLS 1.3 ハンドシェイクは 1 RTT（TCP含め計 2 RTT）",
      badges: [
        { text: "暗号化境界", tone: "enc" },
        { text: "ECDHE + 証明書", tone: "enc" }
      ],
      nodes: [
        { id: "browser", x: 120, y: 170, title: "ブラウザ", ip: "Client (TLS 1.3)", icon: "laptop" },
        { id: "wifi", x: 460, y: 170, title: "経路ルータ / 公衆Wi-Fi", ip: "盗聴リスク地点", icon: "router" },
        { id: "server", x: 800, y: 170, title: "HTTPS サーバ", ip: "example.com:443", icon: "shield" }
      ],
      links: [
        { from: "browser", to: "wifi", label: "無線LAN / ISP" },
        { from: "wifi", to: "server", label: "インターネット" }
      ],
      steps: [
        {
          shortLabel: "TCP確立済",
          title: "前提：TCP 3ウェイハンドシェイク完了直後（まだ平文）",
          mode: "plain",
          modeLabel: "🔓 暗号化前",
          description:
            "ポート443番でTCP接続が確立した直後の状態です。まだ暗号鍵が共有されていないため、このままHTTPリクエストを送ると公衆Wi-Fi上の第三者にパスワードやCookieが丸見えになります。",
          insightTitle: "暗号化されるのは「L4より上」、IP/TCPヘッダは常に平文",
          insight:
            "途中のルータがパケットを宛先まで運ぶために、IPアドレスとポート番号は暗号化できません。TLSはTCPの内側（ペイロード）を強固に保護します。",
          packets: [{ from: "browser", to: "server", label: "TCP Established (Port 443)", style: "plain" }],
          activeNodes: ["browser", "server"],
          nodeStates: {
            browser: { text: "TCP確立 / 鍵なし", tone: "plain" },
            wifi: { text: "通過パケット監視可能", tone: "plain" },
            server: { text: "TLS開始待ち", tone: "route" }
          },
          wiretap: {
            exposed: true,
            summary: "まだ平文状態：Src/Dst IP と Port 443 のTCP接続が開いた状態"
          },
          layers: [
            { layer: "L3", name: "IPv4 (常に平文)", fields: [{ k: "Src → Dst", v: "192.168.1.10 → 93.184.216.34" }] },
            { layer: "L4", name: "TCP (常に平文)", fields: [{ k: "Port", v: "52104 → 443 (HTTPS)" }] },
            { layer: "L7", name: "TLS Layer", fields: [{ k: "Status", v: "未開始（ハンドシェイク待機）", warn: true }] }
          ]
        },
        {
          shortLabel: "ClientHello",
          title: "ブラウザ → サーバ：ClientHello（平文で暗号方式＋公開鍵シェア送信）",
          mode: "plain",
          modeLabel: "🔓 平文 (SNI露出)",
          description:
            "ブラウザが対応暗号スイート（AES-256-GCM等）、接続先ホスト名（SNI: example.com）、そして楕円曲線ディフィー・ヘルマン鍵交換（X25519）の一時公開鍵（Key Share）を送信します。",
          insightTitle: "重要：TLS 1.3でも ClientHello の SNI は平文",
          insight:
            "1台のサーバで複数ドメインを収容するため、SNI（Server Name Indication）は平文で送られます。つまり「どのサイトに接続したか」までは経路上のルータに見えます（※最新規格 ECH で暗号化が進行中）。一方、URLパスや中身は一切送信していません。",
          packets: [
            { from: "browser", to: "wifi", label: "🔓 ClientHello + KeyShare", style: "plain" },
            { from: "wifi", to: "server", label: "🔓 ClientHello + KeyShare", style: "plain", delay: 0.45 }
          ],
          activeNodes: ["browser", "wifi", "server"],
          nodeStates: {
            browser: { text: "一時鍵ペア(X25519)生成", tone: "plain" },
            wifi: { text: "SNI=example.com 視認可", tone: "plain" },
            server: { text: "暗号スイート選択", tone: "route" }
          },
          wiretap: {
            exposed: true,
            summary: "平文で見える情報: SNI=example.com, TLS 1.3, CipherSuites, Client Public KeyShare（秘密鍵は端末外に出ない！）"
          },
          layers: [
            { layer: "L3/L4", name: "IP + TCP", fields: [{ k: "Endpoint", v: "192.168.1.10:52104 → 93.184.216.34:443" }] },
            {
              layer: "L7",
              name: "TLS 1.3 ClientHello (平文)",
              changed: true,
              fields: [
                { k: "SNI (接続先)", v: "example.com (経路上で平文)", warn: true },
                { k: "Cipher Suites", v: "TLS_AES_256_GCM_SHA384, CHACHA20_POLY1305" },
                { k: "Key Share", v: "X25519 PubKey: 0x3b91f4... (使い捨て公開鍵)", diff: true }
              ]
            }
          ]
        },
        {
          shortLabel: "ServerHello",
          title: "サーバ → ブラウザ：ServerHello（共通鍵の材料が揃い、ここから暗号化開始！）",
          mode: "encrypt",
          modeLabel: "🔐 暗号化境界（鍵導出）",
          description:
            "サーバが自分の X25519 一時公開鍵（Server Key Share）を返します。この瞬間に、ブラウザとサーバの双方が「相手の公開鍵 × 自分の秘密鍵」で同じ共有秘密（Shared Secret）を計算でき、ハンドシェイク暗号鍵が誕生します！",
          insightTitle: "ここが暗号化の起点！Forward Secrecy（前方秘匿性）",
          insight:
            "通信路上を流れたのは「使い捨ての公開鍵」だけなので、盗聴者が全パケットを録画していても共有鍵を計算できません。さらに将来サーバの長期秘密鍵が漏洩しても過去の通信を復号できない（前方秘匿性）のがTLS 1.3の強みです。",
          tunnels: [{ from: "browser", to: "server", label: "TLS 1.3 ハンドシェイク暗号化開始" }],
          packets: [
            { from: "server", to: "wifi", label: "ServerHello (KeyShare)", style: "encrypt" },
            { from: "wifi", to: "browser", label: "ServerHello (KeyShare)", style: "encrypt", delay: 0.45 }
          ],
          activeNodes: ["server", "browser"],
          nodeStates: {
            browser: { text: "ECDHE 共通鍵を導出！", tone: "enc" },
            wifi: { text: "鍵計算不能 (X25519)", tone: "enc" },
            server: { text: "ECDHE 共通鍵を導出！", tone: "enc" }
          },
          wiretap: {
            exposed: false,
            summary: "ServerHelloの公開鍵は見えるが、秘密鍵を持たない盗聴者は共有鍵を導出不可能。この直後のメッセージから完全暗号化！"
          },
          layers: [
            {
              layer: "L7",
              name: "TLS 1.3 ServerHello",
              changed: true,
              encrypted: true,
              fields: [
                { k: "Selected Cipher", v: "TLS_AES_256_GCM_SHA384", diff: true },
                { k: "Server KeyShare", v: "X25519 PubKey: 0x8e2c1a...", diff: true },
                { k: "Key Derivation", v: "HKDF → Handshake Traffic Keys 生成完了", cipher: true }
              ]
            }
          ]
        },
        {
          shortLabel: "証明書検証",
          title: "サーバ証明書＆署名（すでに暗号化！）→ 本人確認（CAチェーン検証）",
          mode: "encrypt",
          modeLabel: "🔒 暗号化＋本人認証",
          description:
            "TLS 1.3では、ServerHelloと同じ往復で送られるサーバ証明書（Certificate）・デジタル署名（CertificateVerify）・Finished までが既に暗号化されています。ブラウザはOS内蔵の信頼できる認証局（ルートCA）で証明書を検証し、なりすまし（中間者攻撃）を防ぎます。",
          insightTitle: "TLS 1.2との決定的な違い",
          insight:
            "TLS 1.2ではサーバ証明書が平文で流れていましたが、TLS 1.3では証明書自体も暗号化されるため、証明書内の詳細情報すら盗聴者から隠されます。",
          tunnels: [{ from: "browser", to: "server", label: "AES-256-GCM 暗号化トンネル" }],
          packets: [
            { from: "server", to: "wifi", label: "🔒 {Cert, CertVerify, Finished}", style: "encrypt" },
            { from: "wifi", to: "browser", label: "🔒 {Cert, CertVerify, Finished}", style: "encrypt", delay: 0.45 }
          ],
          activeNodes: ["server", "browser"],
          nodeStates: {
            browser: { text: "CA署名検証 OK (本物)", tone: "enc" },
            wifi: { text: "暗号文のみ (解読不可)", tone: "enc" },
            server: { text: "証明書＆署名送信済", tone: "enc" }
          },
          wiretap: {
            exposed: false,
            summary: "完全暗号化: 0x17 03 03 0b a4 9c 71 e2 04 f8 5b ...（証明書の中身すら見えない）"
          },
          layers: [
            {
              layer: "L7",
              name: "TLS 1.3 Encrypted Handshake",
              encrypted: true,
              changed: true,
              fields: [
                { k: "Record Type", v: "Application Data (暗号化ラップ)", cipher: true },
                {
                  k: "Wire Payload",
                  v: "0x9f 4a c2 7e 11 d8 83 55 b0 2e ... [AEAD Tag]",
                  cipher: true,
                  decrypted: "Certificate(CN=example.com, Issuer=DigiCert) + CertificateVerify(ECDSA-SHA256) + Finished(HMAC)"
                }
              ]
            }
          ]
        },
        {
          shortLabel: "Client Finished",
          title: "ブラウザ → サーバ：暗号化 Finished 送信（TLS 1.3 確立完了！）",
          mode: "encrypt",
          modeLabel: "🔒 アプリ鍵導出完了",
          description:
            "証明書検証に成功したブラウザは、これまでのハンドシェイク全文の改ざん検知ハッシュ（Finished）を暗号化して送信し、アプリケーション通信用の最終共通鍵（Application Traffic Key）へ切り替えます。",
          insightTitle: "わずか1往復（1-RTT）で安全な通信路が完成",
          insight:
            "TLS 1.2では2往復必要だったハンドシェイクを、TLS 1.3では1往復へ半減。さらにこの Client Finished と同じタイミングで最初のHTTPリクエストも一緒に送信できます！",
          tunnels: [{ from: "browser", to: "server", label: "TLS 1.3 Application Traffic Key (AES-256-GCM)" }],
          packets: [
            { from: "browser", to: "wifi", label: "🔒 {Finished}", style: "encrypt" },
            { from: "wifi", to: "server", label: "🔒 {Finished}", style: "encrypt", delay: 0.45 }
          ],
          activeNodes: ["browser", "server"],
          nodeStates: {
            browser: { text: "TLS 1.3 確立 (鍵保護中)", tone: "enc" },
            wifi: { text: "暗号化トンネル通過中", tone: "enc" },
            server: { text: "Finished 検証 OK", tone: "enc" }
          },
          wiretap: {
            exposed: false,
            summary: "盗聴者には乱数にしか見えない: 0x17 03 03 00 35 6d 12 fa 88 c0 ..."
          },
          layers: [
            {
              layer: "L7",
              name: "TLS 1.3 Finished (暗号化)",
              encrypted: true,
              fields: [
                { k: "Encryption", v: "AES-256-GCM (機密性＋改ざん検知)", cipher: true },
                { k: "Wire Payload", v: "0x6d 12 fa 88 c0 41 9b 73 ... [16B GCM Tag]", cipher: true, decrypted: "Finished(verify_data = HMAC-SHA384(transcript_hash))" }
              ]
            }
          ]
        },
        {
          shortLabel: "暗号化HTTP送信",
          title: "暗号化済み HTTP/2 リクエスト送信（URLパス・Cookie・パスワード完全保護）",
          mode: "encrypt",
          modeLabel: "🔒 HTTPS 暗号化通信",
          description:
            "ブラウザが HTTP/2 リクエスト（GET /api/account、Authorizationヘッダ、Cookie等）を AES-256-GCM で暗号化して送信します。通信路上のルータやWi-Fiアクセスポイントは宛先IPだけを見て転送し、中身は1ビットも読めません。",
          insightTitle: "AEAD暗号は「盗聴防止」と「改ざん検知」を同時に実現",
          insight:
            "AES-GCMなどのAEAD方式では、経路上で誰かが暗号文の1ビットでも書き換えると認証タグ（Auth Tag）の検証に失敗し、受信側が即座にパケットを破棄します。",
          tunnels: [{ from: "browser", to: "server", label: "AES-256-GCM 暗号化トンネル" }],
          packets: [
            { from: "browser", to: "wifi", label: "🔒 Encrypted HTTP GET", style: "encrypt" },
            { from: "wifi", to: "server", label: "🔒 Encrypted HTTP GET", style: "encrypt", delay: 0.45 }
          ],
          activeNodes: ["browser", "wifi", "server"],
          nodeStates: {
            browser: { text: "HTTP → AES-GCM暗号化", tone: "enc" },
            wifi: { text: "L3転送のみ (中身不明)", tone: "route" },
            server: { text: "復号 → API処理", tone: "enc" }
          },
          wiretap: {
            exposed: false,
            summary: "盗聴者視点: IP(93.184.216.34:443) 宛ての暗号文のみ。URLパス(/api/account)もCookieも一切見えない！"
          },
          layers: [
            { layer: "L3/L4", name: "IP + TCP (平文ヘッダ)", fields: [{ k: "Routing", v: "192.168.1.10 → 93.184.216.34:443" }] },
            {
              layer: "L7",
              name: "TLS 1.3 Application Data",
              encrypted: true,
              changed: true,
              fields: [
                { k: "Cipher", v: "AES-256-GCM (Nonce自動インクリメント)", cipher: true },
                {
                  k: "Payload",
                  v: "0x4e a7 19 f0 82 6c d4 03 9b 51 e6 77 ... [Tag: 8a2f]",
                  cipher: true,
                  decrypted: "GET /api/account HTTP/2\nHost: example.com\nCookie: session=sec_98a7...\nAuthorization: Bearer eyJhbG..."
                }
              ]
            }
          ]
        },
        {
          shortLabel: "暗号化応答",
          title: "暗号化済み HTTP/2 200 OK レスポンスを受信・復号して画面表示",
          mode: "encrypt",
          modeLabel: "🔒 HTTPS 復号完了",
          description:
            "サーバがレスポンス（HTML/JSON）を共通鍵で暗号化して返送します。ブラウザがGCM認証タグを検証して改ざんがないことを確認した上で復号し、安全なWebページとして描画します。",
          insightTitle: "ブラウザの鍵マークが保証すること",
          insight:
            "①通信相手が証明書のドメイン本人であること、②経路上で盗聴されていないこと、③途中で広告挿入やスクリプト改ざんが行われていないことの3点を保証します。",
          tunnels: [{ from: "browser", to: "server", label: "AES-256-GCM 暗号化トンネル" }],
          packets: [
            { from: "server", to: "wifi", label: "🔒 Encrypted 200 OK", style: "encrypt" },
            { from: "wifi", to: "browser", label: "🔒 Encrypted 200 OK", style: "encrypt", delay: 0.45 }
          ],
          activeNodes: ["server", "browser"],
          nodeStates: {
            browser: { text: "タグ検証＆復号 → 描画", tone: "enc" },
            wifi: { text: "解読不能な暗号文通過", tone: "enc" },
            server: { text: "200 OK 暗号化送信済", tone: "enc" }
          },
          wiretap: {
            exposed: false,
            summary: "盗聴者視点: レスポンス本文も完全暗号化（長さの目安以外は解読不能）"
          },
          layers: [
            {
              layer: "L7",
              name: "TLS 1.3 Application Data",
              encrypted: true,
              fields: [
                { k: "Payload", v: "0xc3 09 77 1f e4 5a 8b 20 6e d1 ... [Tag: 3f9c]", cipher: true, decrypted: "HTTP/2 200 OK\nContent-Type: application/json\n{\"user\":\"Taro\",\"balance\":125000}" }
              ]
            }
          ]
        }
      ]
    },

    /* ======================================================================
       4. IP ルーティング＆ホップ転送（L2 MAC書換 vs L3 IP不変 + NAT）
       ====================================================================== */
    {
      id: "ip-routing",
      category: "routing",
      categoryLabel: "ルーティング",
      name: "IP ルーティング＆NAT転送",
      shortName: "IP ルーティング",
      subtitle: "ルータ通過ごとにMAC・TTL・NATが書き換わり、IP経路が決まる仕組み",
      rfc: "RFC 791 / RFC 3022 (NAPT)",
      layersTag: ["L3 IP", "L2 Ethernet", "NAPT"],
      transport: "IP (コネクションレス)",
      port: "L3のためポートなし (NAPTはL4参照)",
      encryptionSummary: "通常IPヘッダは平文（VPN/IPsec・WireGuard利用時はL3全体を暗号化）",
      routingSummary: "各ルータが最長プレフィックス一致(LPM)で次ホップ決定＋MAC書換＋TTL-1",
      rttCost: "ホップ数 × 伝搬遅延（通常 10〜15 ホップ）",
      badges: [
        { text: "L2書換 / L3不変", tone: "rt" },
        { text: "LPM経路表", tone: "rt" }
      ],
      nodes: [
        { id: "pc", x: 95, y: 170, title: "自宅PC", ip: "192.168.1.10\nMAC AA:01", icon: "laptop" },
        { id: "nat", x: 315, y: 170, title: "家庭用NATルータ", ip: "GW .1.1 / 203.0.113.5\nMAC BB:02", icon: "router" },
        { id: "core", x: 565, y: 170, title: "ISP コアルータ", ip: "198.51.100.1\nMAC CC:03", icon: "router" },
        { id: "dst", x: 815, y: 170, title: "宛先サーバ", ip: "93.184.216.34\nMAC DD:04", icon: "server" }
      ],
      links: [
        { from: "pc", to: "nat", label: "家庭LAN (L2)" },
        { from: "nat", to: "core", label: "光回線 / ISP網" },
        { from: "core", to: "dst", label: "データセンター網" }
      ],
      steps: [
        {
          shortLabel: "サブネット判定",
          title: "PCが宛先IPをサブネットマスクで判定 → デフォルトゲートウェイ宛てに送信",
          mode: "route",
          modeLabel: "🧭 送信元ルーティング判定",
          description:
            "自宅PC（192.168.1.10/24）が 93.184.216.34 へパケットを送る際、「同じLAN内ではない」と判定します。そのため、L3の宛先IPは最終目的地（93.184.216.34）のまま、L2の宛先MACアドレスだけを家庭用ルータ（BB:02）に設定して送り出します。",
          insightTitle: "最重要ルール：IPは「最終目的地」、MACは「次の1ホップ」",
          insight:
            "郵便に例えると、IPアドレスは封筒に書かれた最終住所、MACアドレスは「まずは最寄りの郵便局へ運ぶトラックの行き先」です。",
          packets: [{ from: "pc", to: "nat", label: "DstMAC=BB:02 | TTL=64", style: "route" }],
          activeNodes: ["pc", "nat"],
          nodeStates: {
            pc: { text: "別ネット判定 → GWへ", tone: "route" },
            nat: { text: "フレーム受信 (BB:02)", tone: "route" }
          },
          wiretap: {
            exposed: true,
            summary: "LAN上: SrcMAC=AA:01 DstMAC=BB:02 | SrcIP=192.168.1.10 DstIP=93.184.216.34 TTL=64"
          },
          layers: [
            { layer: "L2", name: "Ethernet Frame", changed: true, fields: [{ k: "Src → Dst MAC", v: "AA:01 → BB:02 (家庭用ルータ)", diff: true }] },
            { layer: "L3", name: "IPv4 Packet", fields: [{ k: "Src → Dst IP", v: "192.168.1.10 → 93.184.216.34" }, { k: "TTL", v: "64" }] },
            { layer: "L4", name: "TCP", fields: [{ k: "Src → Dst Port", v: "51000 → 443" }] }
          ],
          stateTable: {
            title: "自宅PC ローカルルーティングテーブル",
            headers: ["宛先プレフィックス", "ネクストホップ", "出力I/F"],
            rows: [
              { cells: ["192.168.1.0/24", "On-link (直接配送)", "eth0"] },
              { cells: ["0.0.0.0/0 (Default)", "192.168.1.1 (MAC BB:02)", "eth0"], highlight: "match" }
            ]
          }
        },
        {
          shortLabel: "NAPT変換",
          title: "家庭用ルータがプライベートIPをグローバルIPへ NAPT (SNAT) 変換",
          mode: "auth",
          modeLabel: "🔀 NAPT変換＆TTL減算",
          description:
            "192.168.1.10 は家庭内専用のプライベートIPなので、そのままではインターネットから返事が届きません。家庭用ルータは送信元IPをグローバルIP（203.0.113.5）、ポートを40001へ書き換え、変換表に記録します。",
          insightTitle: "ルータ通過時に起きる3大書き換え",
          insight:
            "① L2ヘッダ（MAC）を剥がして次ホップ用に新規作成、② IPのTTLを 64 → 63 へ減算（無限ループ防止）、③ 家庭用ルータの場合はNAPTで送信元IP:Portを変換します。",
          packets: [{ from: "nat", to: "nat", label: "NAPT: .1.10:51000 → 203.0.113.5:40001", style: "auth" }],
          activeNodes: ["nat"],
          nodeStates: {
            pc: { text: "応答待ち", tone: "route" },
            nat: { text: "NAPT登録 & TTL 64→63", tone: "auth" }
          },
          wiretap: {
            exposed: true,
            summary: "ルータ内部処理: 192.168.1.10:51000 ⇄ 203.0.113.5:40001 をNATテーブルに記録"
          },
          layers: [
            { layer: "L2", name: "Ethernet (破棄＆再生成)", changed: true, fields: [{ k: "Action", v: "LAN側MAC(AA:01→BB:02)を剥がす", diff: true }] },
            { layer: "L3", name: "IPv4 (SNAT + TTL-1)", changed: true, fields: [{ k: "Src IP", v: "203.0.113.5 (グローバルIPへ変換)", diff: true }, { k: "Dst IP", v: "93.184.216.34 (不変)" }, { k: "TTL", v: "63 (64 - 1)", diff: true }] },
            { layer: "L4", name: "TCP (Port変換)", changed: true, fields: [{ k: "Src Port", v: "40001 (51000から変換)", diff: true }] }
          ],
          stateTable: {
            title: "家庭用ルータ NAPT 変換テーブル",
            headers: ["内部 (プライベート)", "外部 (グローバル)", "宛先", "状態"],
            rows: [
              { cells: ["192.168.1.10:51000", "203.0.113.5:40001", "93.184.216.34:443", "ACTIVE"], highlight: "match" }
            ]
          }
        },
        {
          shortLabel: "ISPへ転送",
          title: "家庭用ルータ → ISPコアルータへ転送（MACアドレス全面書き換え）",
          mode: "route",
          modeLabel: "🧭 ホップ②転送",
          description:
            "家庭用ルータは新しいL2フレーム（SrcMAC=BB:02 → DstMAC=CC:03）でIPパケットを包み直し、ISPコアルータへ送り出します。",
          insightTitle: "L3の宛先IPは一切変わらない",
          insight:
            "何台のルータを経由しても、最終目的地である Dst IP = 93.184.216.34 は変わりません（通常のIPルーティング）。変わるのは区間ごとのL2ヘッダとTTLだけです。",
          packets: [{ from: "nat", to: "core", label: "DstMAC=CC:03 | TTL=63", style: "route" }],
          activeNodes: ["nat", "core"],
          nodeStates: {
            nat: { text: "WAN側へ送出", tone: "route" },
            core: { text: "ルーティング表検索中", tone: "route" }
          },
          wiretap: {
            exposed: true,
            summary: "ISP区間: SrcMAC=BB:02 DstMAC=CC:03 | SrcIP=203.0.113.5 DstIP=93.184.216.34 TTL=63"
          },
          layers: [
            { layer: "L2", name: "WAN Frame", changed: true, fields: [{ k: "Src → Dst MAC", v: "BB:02 → CC:03 (ISPルータ)", diff: true }] },
            { layer: "L3", name: "IPv4", fields: [{ k: "Src → Dst IP", v: "203.0.113.5 → 93.184.216.34" }, { k: "TTL", v: "63" }] }
          ]
        },
        {
          shortLabel: "LPM経路検索",
          title: "ISPコアルータが「最長プレフィックス一致（LPM）」で最適経路を選択",
          mode: "route",
          modeLabel: "🧭 ルーティングテーブル照合",
          description:
            "ISPコアルータは 93.184.216.34 を自身の巨大なルーティングテーブルと照合します。複数のルートが一致した場合、サブネットマスク長が最も長い（より具体的な）経路「93.184.216.0/24」を選びます。",
          insightTitle: "なぜ「最長一致（Longest Prefix Match）」なのか？",
          insight:
            "0.0.0.0/0（すべてに一致）と 93.184.0.0/16 と 93.184.216.0/24 の3つが同時にヒットしたとき、最も範囲が狭い /24 が最も正確な宛先経路だからです。専用ASIC（TCAM）でナノ秒単位に検索されます。",
          packets: [{ from: "core", to: "core", label: "LPM Match: 93.184.216.0/24", style: "route" }],
          activeNodes: ["core"],
          nodeStates: {
            core: { text: "/24 ヒット! TTL 63→62", tone: "enc" }
          },
          wiretap: {
            exposed: true,
            summary: "コアルータ転送判断: 93.184.216.34 → 一致候補3件から最長の /24 を選択"
          },
          layers: [
            { layer: "L3", name: "IPv4 (TTL-1)", changed: true, fields: [{ k: "Lookup Key", v: "93.184.216.34" }, { k: "Matched Route", v: "93.184.216.0/24 via eth2", diff: true }, { k: "TTL", v: "62 (63 - 1)", diff: true }] }
          ],
          stateTable: {
            title: "ISPコアルータ ルーティングテーブル（LPM照合）",
            headers: ["宛先プレフィックス", "一致長", "ネクストホップ", "判定"],
            rows: [
              { cells: ["0.0.0.0/0", "0 bit", "上流トランジット", "候補"] },
              { cells: ["93.184.0.0/16", "16 bit", "西日本IX", "候補"] },
              { cells: ["93.184.216.0/24", "24 bit", "直接ピア (MAC DD:04)", "★最長一致採用"], highlight: "match" }
            ]
          }
        },
        {
          shortLabel: "宛先へ到着",
          title: "ISPコアルータ → 宛先サーバへ最終配送（MAC再書換 → 受信）",
          mode: "encrypt",
          modeLabel: "✓ 宛先到達 (TTL=62)",
          description:
            "ISPコアルータは再びMACアドレスを CC:03 → DD:04 へ書き換えて送出。宛先サーバは自分のMACとIPであることを確認し、L2/L3ヘッダを剥がして上位のTCP/TLS層へデータを渡します。",
          insightTitle: "traceroute が経路を調べられる理由",
          insight:
            "tracerouteコマンドは、わざと TTL=1, 2, 3... のパケットを送り、TTLが0になった各ルータから返ってくる「ICMP Time Exceeded」を集めることで全ホップのIPを可視化しています。",
          packets: [{ from: "core", to: "dst", label: "DstMAC=DD:04 | TTL=62", style: "encrypt" }],
          activeNodes: ["core", "dst"],
          nodeStates: {
            core: { text: "MAC書換 → 送出済", tone: "route" },
            dst: { text: "パケット到達 OK!", tone: "enc" }
          },
          wiretap: {
            exposed: true,
            summary: "最終ホップ: SrcMAC=CC:03 DstMAC=DD:04 | SrcIP=203.0.113.5 DstIP=93.184.216.34 TTL=62"
          },
          layers: [
            { layer: "L2", name: "Ethernet Frame", changed: true, fields: [{ k: "Src → Dst MAC", v: "CC:03 → DD:04 (宛先サーバ)", diff: true }] },
            { layer: "L3", name: "IPv4", fields: [{ k: "Src → Dst IP", v: "203.0.113.5 → 93.184.216.34" }, { k: "TTL", v: "62" }] }
          ]
        },
        {
          shortLabel: "応答返送",
          title: "宛先サーバからの応答パケットが 203.0.113.5:40001 宛てに帰還",
          mode: "route",
          modeLabel: "🧭 戻りルーティング",
          description:
            "サーバは送信元IPだったグローバルIP（203.0.113.5）のポート40001宛てに応答を返します。サーバは自宅PCのプライベートIP（192.168.1.10）の存在を知りません。",
          insightTitle: "非対称ルーティング（行きと帰りで経路が違うことも）",
          insight:
            "インターネットでは各ルータが独立して最短経路を選ぶため、行き（往路）と帰り（復路）で全く別のルータ群を通ることも珍しくありません。",
          packets: [
            { from: "dst", to: "core", label: "Reply → 203.0.113.5:40001", style: "route" },
            { from: "core", to: "nat", label: "Reply → 203.0.113.5:40001", style: "route", delay: 0.45 }
          ],
          activeNodes: ["dst", "core", "nat"],
          nodeStates: {
            dst: { text: "応答送出済", tone: "route" },
            core: { text: "203.0.113.0/24 転送", tone: "route" },
            nat: { text: "Port 40001 を逆引き", tone: "auth" }
          },
          wiretap: {
            exposed: true,
            summary: "戻りパケット: SrcIP=93.184.216.34:443 → DstIP=203.0.113.5:40001"
          },
          layers: [
            { layer: "L3", name: "IPv4", fields: [{ k: "Src → Dst IP", v: "93.184.216.34 → 203.0.113.5" }] },
            { layer: "L4", name: "TCP", fields: [{ k: "Src → Dst Port", v: "443 → 40001" }] }
          ]
        },
        {
          shortLabel: "DNAT逆変換",
          title: "家庭用ルータがNAPT表を逆引きして自宅PC（192.168.1.10）へ配送",
          mode: "encrypt",
          modeLabel: "✓ 逆変換＆配送完了",
          description:
            "家庭用ルータはNAPTテーブルから「ポート40001の持ち主は 192.168.1.10:51000 だ」と特定し、宛先IPとポートを元に戻して自宅PCへ届けます。これで家庭内の複数台が1つのグローバルIPを共有できます。",
          insightTitle: "NAPTが簡易ファイアウォールとして働く理由",
          insight:
            "外部から突然届いたパケットはNAPTテーブルに該当エントリがないため、家庭用ルータによって自動的に破棄されます。",
          packets: [{ from: "nat", to: "pc", label: "DNAT → 192.168.1.10:51000", style: "encrypt" }],
          activeNodes: ["nat", "pc"],
          nodeStates: {
            nat: { text: "DNAT逆変換 OK", tone: "enc" },
            pc: { text: "応答データ受信完了!", tone: "enc" }
          },
          wiretap: {
            exposed: true,
            summary: "LAN内最終配送: DstMAC=AA:01 | DstIP=192.168.1.10:51000"
          },
          layers: [
            { layer: "L2", name: "Ethernet", changed: true, fields: [{ k: "Src → Dst MAC", v: "BB:02 → AA:01 (自宅PC)", diff: true }] },
            { layer: "L3", name: "IPv4 (DNAT復元)", changed: true, fields: [{ k: "Dst IP", v: "192.168.1.10 (復元)", diff: true }] },
            { layer: "L4", name: "TCP (Port復元)", changed: true, fields: [{ k: "Dst Port", v: "51000 (復元)", diff: true }] }
          ]
        }
      ]
    },

    /* ======================================================================
       5. BGP / OSPF 経路制御プロトコル（インターネットの地図づくり）
       ====================================================================== */
    {
      id: "bgp-ospf",
      category: "routing",
      categoryLabel: "ルーティング",
      name: "BGP / OSPF 経路制御",
      shortName: "BGP / OSPF",
      subtitle: "AS内最短経路（OSPF）と世界のISP間経路広報・障害迂回（BGP-4）",
      rfc: "RFC 4271 (BGP-4) / RFC 2328 (OSPF)",
      layersTag: ["L7 BGP", "L3 OSPF", "L4 TCP/179"],
      transport: "BGP: TCP 179 / OSPF: IP Proto 89",
      port: "179 (BGP)",
      encryptionSummary: "RPKI（経路署名）とTCP-AO/MD5でBGPハイジャックや偽経路を防御",
      routingSummary: "OSPFはAS内の最短コスト計算、BGPはAS_PATHでISP間の最適経路を選択",
      rttCost: "障害検知から経路収束まで OSPFは数秒 / BGPは数秒〜数十秒",
      badges: [
        { text: "AS_PATH制御", tone: "rt" },
        { text: "障害自動迂回", tone: "rt" }
      ],
      nodes: [
        { id: "ospf_r1", x: 105, y: 170, title: "社内ルータ R1", ip: "AS 65001 (OSPF Area 0)", icon: "router" },
        { id: "as1", x: 330, y: 170, title: "自社エッジ BGP", ip: "AS 65001\n203.0.113.0/24", icon: "router" },
        { id: "as2", x: 580, y: 74, title: "ISP-A (直結)", ip: "AS 65002 (1 hop)", icon: "globe" },
        { id: "as3", x: 580, y: 268, title: "ISP-B (迂回)", ip: "AS 65003 → AS 65004", icon: "globe" },
        { id: "cloud", x: 820, y: 170, title: "クラウド網", ip: "AS 65010\n198.51.100.0/24", icon: "server" }
      ],
      links: [
        { from: "ospf_r1", to: "as1", label: "IGP: OSPF" },
        { from: "as1", to: "as2", label: "eBGP (主系)" },
        { from: "as2", to: "cloud", label: "AS65002→65010" },
        { from: "as1", to: "as3", label: "eBGP (予備系)" },
        { from: "as3", to: "cloud", label: "AS65003→65004→65010" }
      ],
      steps: [
        {
          shortLabel: "OSPF Hello",
          title: "AS内部（IGP）：OSPFが Hello と LSA で社内トポロジを自動把握",
          mode: "route",
          modeLabel: "🧭 AS内 OSPF学習",
          description:
            "自社ネットワーク（AS 65001）の内部では IGP である OSPF が動作します。隣接ルータ間で Hello パケットを交換してリンク状態（LSA）を共有し、ダイクストラ法（SPF）で回線帯域に応じた最短経路を自動計算します。",
          insightTitle: "IGP（AS内）と EGP（AS間）の役割分担",
          insight:
            "組織内では高速・細密なコスト計算ができる OSPF を使い、ISPやクラウドなど異なる組織（AS：自律システム）同士をつなぐときにポリシー重視の BGP を使います。",
          packets: [
            { from: "ospf_r1", to: "as1", label: "OSPF Hello / LSA (Cost=10)", style: "route" },
            { from: "as1", to: "ospf_r1", label: "OSPF LSA Ack", style: "route", delay: 0.45 }
          ],
          activeNodes: ["ospf_r1", "as1"],
          nodeStates: {
            ospf_r1: { text: "SPF最短経路計算済", tone: "route" },
            as1: { text: "AS内LSDB同期完了", tone: "route" }
          },
          wiretap: {
            exposed: true,
            summary: "IP Proto 89 (OSPF) Multicast 224.0.0.5 — Hello / Router LSA 交換"
          },
          layers: [
            { layer: "L3", name: "IPv4 Multicast", fields: [{ k: "Dst IP", v: "224.0.0.5 (AllSPFRouters)" }, { k: "Protocol", v: "89 (OSPF)" }] },
            { layer: "L3+", name: "OSPF LSA", changed: true, fields: [{ k: "Area ID", v: "0.0.0.0 (Backbone Area)" }, { k: "Metric (Cost)", v: "10 (10Gbps Link)", diff: true }] }
          ]
        },
        {
          shortLabel: "BGPピア確立",
          title: "AS間（EGP）：TCP 179番で隣接ISPと eBGP セッション確立",
          mode: "route",
          modeLabel: "🧭 BGP OPEN交換",
          description:
            "自社エッジルータ（AS 65001）が、上流の ISP-A（AS 65002）と ISP-B（AS 65003）に対して TCP ポート179番で接続し、BGP OPEN メッセージを交換してピア（ネイバー）を確立します。",
          insightTitle: "なぜBGPはTCPの上で動くのか？",
          insight:
            "世界中の100万件近いフルルート経路表を欠損なく確実に同期する必要があるため、信頼性と再送制御をTCP（Port 179）に任せています。",
          packets: [
            { from: "as1", to: "as2", label: "BGP OPEN (AS65001)", style: "route" },
            { from: "as1", to: "as3", label: "BGP OPEN (AS65001)", style: "route" }
          ],
          activeNodes: ["as1", "as2", "as3"],
          nodeStates: {
            as1: { text: "eBGP Established ×2", tone: "enc" },
            as2: { text: "BGP Peer UP", tone: "enc" },
            as3: { text: "BGP Peer UP", tone: "enc" }
          },
          wiretap: {
            exposed: true,
            summary: "TCP:179 BGP OPEN — MyAS=65001 HoldTime=90 BGP-ID=203.0.113.1"
          },
          layers: [
            { layer: "L4", name: "TCP", fields: [{ k: "Dst Port", v: "179 (BGP)", diff: true }] },
            { layer: "L7", name: "BGP OPEN", changed: true, fields: [{ k: "Version / My AS", v: "BGP-4 / AS 65001" }, { k: "Hold Timer", v: "90 sec (Keepalive 30s)" }] }
          ]
        },
        {
          shortLabel: "経路広報①",
          title: "クラウド網（AS 65010）が 198.51.100.0/24 を両ISP経由で BGP UPDATE 広報",
          mode: "route",
          modeLabel: "🧭 BGP UPDATE 伝播",
          description:
            "クラウド網が「198.51.100.0/24 は私のネットワークです」と経路を広報します。各ISPは転送するたびに自分のAS番号を AS_PATH の先頭に追記していきます。",
          insightTitle: "AS_PATH がループ防止と距離指標を兼ねる",
          insight:
            "もし受け取った経路の AS_PATH に自分のAS番号が含まれていれば「経路が1周して戻ってきた（ループ）」と即座に気付いて破棄できます。",
          packets: [
            { from: "cloud", to: "as2", label: "UPDATE [65010]", style: "route" },
            { from: "cloud", to: "as3", label: "UPDATE [65004, 65010]", style: "route" },
            { from: "as2", to: "as1", label: "UPDATE [65002, 65010]", style: "route", delay: 0.45 },
            { from: "as3", to: "as1", label: "UPDATE [65003, 65004, 65010]", style: "route", delay: 0.45 }
          ],
          activeNodes: ["cloud", "as2", "as3", "as1"],
          nodeStates: {
            as1: { text: "2経路を受信・比較", tone: "route" },
            as2: { text: "AS_PATH追記: 65002", tone: "route" },
            as3: { text: "AS_PATH追記: 65003", tone: "route" },
            cloud: { text: "198.51.100.0/24 広報", tone: "route" }
          },
          wiretap: {
            exposed: true,
            summary: "BGP UPDATE: Prefix=198.51.100.0/24 | Path1=[65002 65010] vs Path2=[65003 65004 65010]"
          },
          layers: [
            {
              layer: "L7",
              name: "BGP UPDATE Message",
              changed: true,
              fields: [
                { k: "NLRI (Prefix)", v: "198.51.100.0/24", diff: true },
                { k: "Path via ISP-A", v: "AS_PATH: [65002, 65010] (長さ 2)", diff: true },
                { k: "Path via ISP-B", v: "AS_PATH: [65003, 65004, 65010] (長さ 3)" }
              ]
            }
          ],
          stateTable: {
            title: "自社エッジルータ (AS 65001) BGP 経路テーブル",
            headers: ["宛先", "Next Hop", "AS_PATH", "RPKI検証", "採用"],
            rows: [
              { cells: ["198.51.100.0/24", "ISP-A (AS65002)", "65002 65010 (2)", "Valid ✓", "★Best"], highlight: "enc" },
              { cells: ["198.51.100.0/24", "ISP-B (AS65003)", "65003 65004 65010 (3)", "Valid ✓", "Backup"] }
            ]
          }
        },
        {
          shortLabel: "RPKI＆最適選択",
          title: "RPKI署名検証＋AS_PATH長比較で ISP-A（主系）を最適経路に決定",
          mode: "encrypt",
          modeLabel: "🔒 RPKI検証＆主系採用",
          description:
            "自社エッジルータは、まず RPKI（ROA電子証明書）で「本当にAS 65010が 198.51.100.0/24 の正当な所有者か」を検証（BGPハイジャック防御）。その上で AS_PATH が短い ISP-A 経由を主系ルートとしてFIBへ書き込み、通信を開始します。",
          insightTitle: "BGPハイジャックと RPKI（ROV）",
          insight:
            "かつてBGPは「性善説」で動いていたため、誤設定や悪意あるISPが他社のIP帯を広報すると世界中の通信が吸い込まれる大障害（BGPハイジャック）が起きました。現在は暗号署名に基づく RPKI 検証で不正経路を自動破棄します。",
          packets: [
            { from: "ospf_r1", to: "as1", label: "Data → 198.51.100.10", style: "encrypt" },
            { from: "as1", to: "as2", label: "主系転送 (ISP-A)", style: "encrypt", delay: 0.35 },
            { from: "as2", to: "cloud", label: "到着 OK", style: "encrypt", delay: 0.68 }
          ],
          activeNodes: ["ospf_r1", "as1", "as2", "cloud"],
          nodeStates: {
            as1: { text: "RPKI Valid → ISP-A採用", tone: "enc" },
            as2: { text: "主系トラフィック通過", tone: "enc" },
            as3: { text: "予備系待機", tone: "route" }
          },
          wiretap: {
            exposed: false,
            summary: "RPKI ROA署名検証成功：正当なAS 65010への最短主系（ISP-A）で正常疎通"
          },
          layers: [
            { layer: "Control", name: "RPKI Origin Validation", encrypted: true, fields: [{ k: "ROA Status", v: "VALID (AS65010 matches 198.51.100.0/24)", cipher: true }] },
            { layer: "L3", name: "FIB Forwarding", fields: [{ k: "Active Next-Hop", v: "ISP-A (AS 65002)", diff: true }] }
          ]
        },
        {
          shortLabel: "障害＆WITHDRAW",
          title: "障害発生！ISP-A回線が切断 → BGP WITHDRAW で経路取り消し",
          mode: "plain",
          modeLabel: "⚠ 回線障害検知",
          description:
            "ISP-A とクラウド網の間で光ファイバ切断障害が発生！ISP-Aは即座に「198.51.100.0/24 へはもう到達できない」という BGP WITHDRAW（経路取り消し）メッセージを自社エッジルータへ通知します。",
          insightTitle: "インターネットの驚異的な自己修復力",
          insight:
            "誰かが手動で設定を変えなくても、BGPの WITHDRAW と Keepalive タイムアウト（またはBFD高速検知）により、故障したリンクを世界中の経路表から自動的に切り離します。",
          downLinks: [{ from: "as2", to: "cloud" }],
          packets: [
            { from: "as2", to: "as1", label: "⚠ BGP WITHDRAW 198.51.100.0/24", style: "plain" }
          ],
          activeNodes: ["as2", "as1"],
          nodeStates: {
            as1: { text: "ISP-A経路を削除！", tone: "plain" },
            as2: { text: "× クラウド間リンクダウン", tone: "plain" },
            as3: { text: "予備系ルート健全", tone: "enc" }
          },
          wiretap: {
            exposed: true,
            summary: "BGP UPDATE (Withdrawn Routes): 198.51.100.0/24 を経路表から即時削除"
          },
          layers: [
            {
              layer: "L7",
              name: "BGP UPDATE (Withdraw)",
              changed: true,
              fields: [
                { k: "Withdrawn Route", v: "198.51.100.0/24", warn: true },
                { k: "Reason", v: "ISP-A ↔ AS65010 Link Down", warn: true }
              ]
            }
          ]
        },
        {
          shortLabel: "自動迂回完了",
          title: "予備系 ISP-B（AS 65003）へ自動フェイルオーバーして通信継続！",
          mode: "encrypt",
          modeLabel: "✓ 迂回ルート収束",
          description:
            "ISP-Aの経路が消えた瞬間に、自社エッジルータは控えとして保持していた ISP-B 経由の経路（AS_PATH: 65003 65004 65010）を自動で Best Path に昇格。通信は途切れることなく迂回ルートでクラウドへ届きます。",
          insightTitle: "マルチホーミングによる高可用性",
          insight:
            "複数の異なるISPとBGPピアを張っておく（マルチホーミング）ことで、片方のISPや海底ケーブルが断線してもサービスを止めずに運用できます。",
          downLinks: [{ from: "as2", to: "cloud" }],
          packets: [
            { from: "ospf_r1", to: "as1", label: "Data → 198.51.100.10", style: "encrypt" },
            { from: "as1", to: "as3", label: "迂回転送 (ISP-B)", style: "encrypt", delay: 0.35 },
            { from: "as3", to: "cloud", label: "迂回到着 OK!", style: "encrypt", delay: 0.68 }
          ],
          activeNodes: ["ospf_r1", "as1", "as3", "cloud"],
          nodeStates: {
            as1: { text: "ISP-Bへ自動切替完了", tone: "enc" },
            as2: { text: "× 回線断（隔離済）", tone: "plain" },
            as3: { text: "迂回トラフィック転送中", tone: "enc" },
            cloud: { text: "正常受信継続", tone: "enc" }
          },
          wiretap: {
            exposed: false,
            summary: "BGP収束完了：ISP-B (AS65003→AS65004→AS65010) 経由で自動復旧"
          },
          layers: [
            { layer: "L3", name: "FIB Updated", changed: true, fields: [{ k: "New Best Path", v: "ISP-B [65003, 65004, 65010]", diff: true }] }
          ],
          stateTable: {
            title: "自社エッジルータ (AS 65001) BGP 経路テーブル（迂回後）",
            headers: ["宛先", "Next Hop", "AS_PATH", "状態"],
            rows: [
              { cells: ["198.51.100.0/24", "ISP-A (AS65002)", "(Withdrawn)", "削除済"] },
              { cells: ["198.51.100.0/24", "ISP-B (AS65003)", "65003 65004 65010", "★Best (迂回中)"], highlight: "enc" }
            ]
          }
        }
      ]
    },

    /* ======================================================================
       6. OAuth 2.0 + PKCE / OIDC 認証フロー
       ====================================================================== */
    {
      id: "oauth2",
      category: "auth",
      categoryLabel: "認証",
      name: "OAuth 2.0 + PKCE / OIDC 認証",
      shortName: "OAuth 2.0 / OIDC",
      subtitle: "「〜でログイン」の裏側 — フロントチャネル・PKCE検証・JWT発行",
      rfc: "RFC 6749 / RFC 7636 / OIDC 1.0",
      layersTag: ["L7 HTTPS", "OAuth 2.0", "JWT / JWS"],
      transport: "HTTPS (TLS 1.3 必須)",
      port: "443",
      encryptionSummary: "全通信TLS暗号化＋ID Token(JWT)の公開鍵署名検証＋PKCEハッシュ検証",
      routingSummary: "ブラウザ経由(フロントチャネル)とサーバ間直接通信(バックチャネル)を分離",
      rttCost: "認可リダイレクト＋トークン交換で 3〜4 往復",
      badges: [
        { text: "PKCE防御", tone: "auth" },
        { text: "JWT署名", tone: "enc" }
      ],
      nodes: [
        { id: "user", x: 105, y: 170, title: "ユーザー\n(ブラウザ)", ip: "Front-Channel", icon: "laptop" },
        { id: "app", x: 380, y: 74, title: "利用アプリ\n(Client / RP)", ip: "app.example.jp", icon: "server" },
        { id: "idp", x: 660, y: 170, title: "認可サーバ / IdP", ip: "auth.idp.com", icon: "key" },
        { id: "api", x: 825, y: 74, title: "リソースAPI", ip: "api.idp.com", icon: "shield" }
      ],
      links: [
        { from: "user", to: "app", label: "ブラウザ操作" },
        { from: "user", to: "idp", label: "フロントチャネル (リダイレクト)" },
        { from: "app", to: "idp", label: "バックチャネル (サーバ間TLS)" },
        { from: "app", to: "api", label: "Bearer Token API呼出" }
      ],
      steps: [
        {
          shortLabel: "PKCE生成",
          title: "アプリがランダムな code_verifier と SHA-256 ハッシュ（code_challenge）を生成",
          mode: "auth",
          modeLabel: "🔑 PKCE 準備",
          description:
            "ユーザーが「ログイン」を押すと、アプリは秘密の乱数 code_verifier を生成し、その一方向ハッシュである code_challenge を計算します。さらにCSRF対策の state も用意して認可サーバへリダイレクトさせます。",
          insightTitle: "なぜ PKCE（ピクシー）が現代の必須要件なのか？",
          insight:
            "スマホアプリやSPAでは、リダイレクトURL上の「認可コード」が悪意ある別アプリに横取りされる危険があります。PKCEなら元の code_verifier を持つ正規アプリしかトークン交換できません。",
          tunnels: [
            { from: "user", to: "app", label: "HTTPS" },
            { from: "user", to: "idp", label: "HTTPS" }
          ],
          packets: [{ from: "user", to: "app", label: "「IdPでログイン」クリック", style: "auth" }],
          activeNodes: ["user", "app"],
          nodeStates: {
            user: { text: "ログイン開始", tone: "auth" },
            app: { text: "verifier & challenge生成", tone: "auth" }
          },
          wiretap: {
            exposed: false,
            summary: "HTTPS保護下：code_verifier はアプリ内部に秘匿し、ハッシュ済みの code_challenge だけを次ステップで送信"
          },
          layers: [
            {
              layer: "L7",
              name: "PKCE Parameters",
              changed: true,
              fields: [
                { k: "code_verifier", v: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk (秘匿)", warn: true },
                { k: "code_challenge", v: "BASE64URL(SHA256(verifier)) = E9Melhoa2Owv...", diff: true },
                { k: "state / nonce", v: "CSRF防止・リプレイ防止用ランダム値" }
              ]
            }
          ]
        },
        {
          shortLabel: "認可リダイレクト",
          title: "ブラウザが認可サーバ（IdP）へリダイレクト（フロントチャネル）",
          mode: "auth",
          modeLabel: "🔑 認可リクエスト",
          description:
            "アプリの指示（HTTP 302）により、ブラウザは認可サーバのログイン画面へ遷移します。URLクエリに client_id・scope（openid profile）・code_challenge を載せて送ります。",
          insightTitle: "パスワードを利用アプリに一切渡さない設計",
          insight:
            "ログインIDやパスワードを入力するのは信頼できる認可サーバ（IdP）の画面だけです。利用アプリ（Client）はユーザーのパスワードを1文字も知らずに認証できます。",
          tunnels: [{ from: "user", to: "idp", label: "HTTPS (Front-Channel)" }],
          packets: [{ from: "user", to: "idp", label: "GET /authorize?code_challenge=...", style: "auth" }],
          activeNodes: ["user", "idp"],
          nodeStates: {
            user: { text: "IdPログイン画面表示", tone: "auth" },
            idp: { text: "challenge記憶＆認証要求", tone: "auth" }
          },
          wiretap: {
            exposed: false,
            summary: "TLS暗号化済み（ただしブラウザ履歴やリダイレクトURLに残るため、アクセストークン自体は絶対にURLに載せない！）"
          },
          layers: [
            {
              layer: "L7",
              name: "HTTPS 302 → /authorize",
              changed: true,
              fields: [
                { k: "response_type", v: "code (認可コードフロー)" },
                { k: "scope", v: "openid profile email" },
                { k: "code_challenge", v: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", diff: true },
                { k: "method", v: "S256 (SHA-256)" }
              ]
            }
          ]
        },
        {
          shortLabel: "本人認証＆同意",
          title: "ユーザーが IdP 上でパスワード / Passkey 認証＆権限同意",
          mode: "encrypt",
          modeLabel: "🔒 IdP 本人確認",
          description:
            "ユーザーは IdP 上で生体認証（Passkey / WebAuthn）やMFAを完了し、「利用アプリにプロフィール閲覧を許可しますか？」に同意します。",
          insightTitle: "認可（Authorization）と認証（Authentication）",
          insight:
            "OAuth 2.0は「APIアクセス権限の委譲（認可）」、OpenID Connect（OIDC）はその上に「誰がログインしたか（認証）」を載せた仕様です。",
          tunnels: [{ from: "user", to: "idp", label: "HTTPS (MFA / Passkey)" }],
          packets: [{ from: "user", to: "idp", label: "🔒 Passkey認証 + 同意", style: "encrypt" }],
          activeNodes: ["user", "idp"],
          nodeStates: {
            user: { text: "Passkey / 同意完了", tone: "enc" },
            idp: { text: "短命な認可コード発行", tone: "enc" }
          },
          wiretap: {
            exposed: false,
            summary: "TLS 1.3 + WebAuthn 公開鍵署名によりフィッシング耐性も確保"
          },
          layers: [
            { layer: "L7", name: "IdP Authentication", encrypted: true, fields: [{ k: "Auth Method", v: "Passkey (FIDO2 / WebAuthn)", cipher: true }, { k: "Consent", v: "profile, email 許可済" }] }
          ]
        },
        {
          shortLabel: "認可コード返却",
          title: "IdP → ブラウザ経由で使い捨ての「認可コード（code）」をアプリへ返却",
          mode: "auth",
          modeLabel: "🔑 短命コード返却",
          description:
            "IdPはブラウザをアプリのコールバックURLへ戻します。このときURLに載るのは「1回限り・有効期限60秒」の使い捨て認可コード（code=SplxlOBe...）だけです。",
          insightTitle: "なぜ直接アクセストークンを返さず、一度 code を挟むのか？",
          insight:
            "ブラウザのURLバー・アクセスログ・Referer経由で漏洩するリスクがあるため、高権限なトークンはブラウザを通さず次の「バックチャネル」で安全に受け渡します。",
          tunnels: [
            { from: "user", to: "idp", label: "HTTPS" },
            { from: "user", to: "app", label: "HTTPS" }
          ],
          packets: [
            { from: "idp", to: "user", label: "302 ?code=SplxlO...&state=xyz", style: "auth" },
            { from: "user", to: "app", label: "GET /callback?code=SplxlO...", style: "auth", delay: 0.45 }
          ],
          activeNodes: ["idp", "user", "app"],
          nodeStates: {
            user: { text: "コールバック転送", tone: "auth" },
            app: { text: "state一致確認 OK", tone: "enc" }
          },
          wiretap: {
            exposed: false,
            summary: "HTTPS保護下：仮にcodeが漏れても、code_verifier と client_secret 無しでは換金不可"
          },
          layers: [
            { layer: "L7", name: "Callback Request", changed: true, fields: [{ k: "code", v: "SplxlOBeZQQYbYS6WxSbIA (1回限り)", diff: true }, { k: "state", v: "xyz987 (アプリ保存値と一致確認)" }] }
          ]
        },
        {
          shortLabel: "バックチャネル交換",
          title: "アプリサーバ → IdP：バックチャネル（TLS）で code + code_verifier を送信",
          mode: "encrypt",
          modeLabel: "🔒 サーバ間直接検証",
          description:
            "アプリのバックエンドがブラウザを経由せず直接 IdP の /token エンドポイントへ通信し、認可コード・元の code_verifier・client_secret を提出します。",
          insightTitle: "PKCE 検証の核心",
          insight:
            "IdPは提出された code_verifier を SHA-256 でハッシュし、ステップ2で預かっていた code_challenge と完全一致するかを検証します。一致すれば正当なアプリであることが数学的に証明されます。",
          tunnels: [{ from: "app", to: "idp", label: "Back-Channel TLS 1.3 (ブラウザ非経由)" }],
          packets: [{ from: "app", to: "idp", label: "🔒 POST /token (code + verifier)", style: "encrypt" }],
          activeNodes: ["app", "idp"],
          nodeStates: {
            app: { text: "トークン交換要求", tone: "enc" },
            idp: { text: "SHA256(verifier)==challenge ✓", tone: "enc" }
          },
          wiretap: {
            exposed: false,
            summary: "データセンター間のTLS通信：ユーザーのブラウザにも一切露出しない完全バックチャネル"
          },
          layers: [
            {
              layer: "L7",
              name: "POST /oauth/token (TLS 1.3)",
              encrypted: true,
              changed: true,
              fields: [
                { k: "grant_type", v: "authorization_code" },
                { k: "code", v: "SplxlOBeZQQYbYS6WxSbIA" },
                { k: "code_verifier", v: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r...", cipher: true },
                { k: "client_secret", v: "cs_live_•••••••• (秘匿認証)", cipher: true }
              ]
            }
          ]
        },
        {
          shortLabel: "JWT発行",
          title: "IdP → アプリ：Access Token と 署名付き ID Token（JWT）を発行",
          mode: "encrypt",
          modeLabel: "🔒 JWT 署名発行",
          description:
            "検証に合格した IdP は、API呼び出し用の Access Token と、ユーザー識別情報が入った ID Token（JWT：JSON Web Token）に秘密鍵でデジタル署名して返却します。",
          insightTitle: "JWTは「暗号化」ではなく「署名（改ざん検知）」！",
          insight:
            "通常のJWT（JWS）はBase64URLでエンコードされているだけなので中身は誰でもデコードできます。しかしIdPの秘密鍵で署名されているため、1文字でも改ざんすると検証エラーになります。",
          tunnels: [{ from: "app", to: "idp", label: "Back-Channel TLS 1.3" }],
          packets: [{ from: "idp", to: "app", label: "🔒 Access Token + ID Token (JWT)", style: "encrypt" }],
          activeNodes: ["idp", "app"],
          nodeStates: {
            idp: { text: "RS256署名トークン発行", tone: "enc" },
            app: { text: "JWKS公開鍵で署名検証OK", tone: "enc" }
          },
          wiretap: {
            exposed: false,
            summary: "TLS暗号化応答でトークン受信 → アプリ側で exp/aud/iss/nonce と署名を厳密検証"
          },
          layers: [
            {
              layer: "L7",
              name: "JWT (ID Token) 構造",
              encrypted: true,
              changed: true,
              fields: [
                { k: "Header", v: "{\"alg\":\"RS256\",\"kid\":\"key-2026\"}" },
                { k: "Payload", v: "{\"sub\":\"user_42\",\"email\":\"taro@example.jp\",\"exp\":179654...}", diff: true },
                { k: "Signature", v: "RSASSA-PKCS1-v1_5(Header.Payload, IdP_PrivKey)", cipher: true }
              ]
            }
          ]
        },
        {
          shortLabel: "Bearer API呼出",
          title: "アプリ → リソースAPI：Authorization: Bearer <Token> で保護データ取得",
          mode: "encrypt",
          modeLabel: "🔒 認可済みAPIアクセス",
          description:
            "アプリは取得した Access Token を HTTP の Authorization ヘッダに添えてリソースAPIを呼び出します。APIサーバはトークンの署名・有効期限・スコープを検証し、許可されたデータだけを返却します。",
          insightTitle: "ステートレス検証の高速さ",
          insight:
            "JWT形式のAccess Tokenなら、リソースAPIは毎回IdPへ問い合わせなくてもキャッシュ済みの公開鍵（JWKS）だけで即座に正当性を検証できます。",
          tunnels: [{ from: "app", to: "api", label: "HTTPS + Bearer Token" }],
          packets: [
            { from: "app", to: "api", label: "🔒 GET /me (Bearer Token)", style: "encrypt" },
            { from: "api", to: "app", label: "🔒 200 OK {profile}", style: "encrypt", delay: 0.48 }
          ],
          activeNodes: ["app", "api"],
          nodeStates: {
            app: { text: "ログイン完了・セッション確立", tone: "enc" },
            api: { text: "Scope検証 OK → 応答", tone: "enc" }
          },
          wiretap: {
            exposed: false,
            summary: "全区間TLS暗号化＋短命Access Tokenによる最小権限アクセス完了"
          },
          layers: [
            {
              layer: "L7",
              name: "HTTP API Request",
              encrypted: true,
              fields: [
                { k: "Authorization", v: "Bearer eyJhbGciOiJSUzI1NiIs...", cipher: true },
                { k: "API Verification", v: "Signature OK / Scope: profile / Not Expired", diff: true }
              ]
            }
          ]
        }
      ]
    },

    /* ======================================================================
       7. HTTP/3 (QUIC) — UDP上での高速暗号化＆HOLブロッキング解消
       ====================================================================== */
    {
      id: "quic",
      category: "security",
      categoryLabel: "暗号化・Web",
      name: "HTTP/3 (QUIC) 次世代通信",
      shortName: "HTTP/3 (QUIC)",
      subtitle: "UDP上でTLS 1.3統合・ストリーム独立多重化・Wi-Fi→5Gシームレス切替",
      rfc: "RFC 9000 / RFC 9114",
      layersTag: ["L7 HTTP/3", "QUIC + TLS 1.3", "L4 UDP/443"],
      transport: "UDP 443 (QUICが信頼性実装)",
      port: "443 (UDP)",
      encryptionSummary: "TLS 1.3がプロトコルに必須統合。パケット番号などヘッダの大半まで暗号化",
      routingSummary: "IPが変わってもConnection ID(CID)で接続を維持（コネクションマイグレーション）",
      rttCost: "初回 1 RTT / 再接続時 0 RTT（TCP+TLSの半分以下）",
      badges: [
        { text: "1-RTT統合暗号化", tone: "enc" },
        { text: "HOL解消 / CID", tone: "rt" }
      ],
      nodes: [
        { id: "mobile", x: 110, y: 170, title: "スマホ (HTTP/3)", ip: "Wi-Fi → 5G 移動中", icon: "laptop" },
        { id: "wifi", x: 420, y: 82, title: "Wi-Fi 経路", ip: "192.168.1.25", icon: "router" },
        { id: "cell", x: 420, y: 258, title: "5G モバイル網", ip: "100.64.88.12", icon: "router" },
        { id: "cdn", x: 800, y: 170, title: "HTTP/3 エッジCDN", ip: "cdn.example.com:443", icon: "shield" }
      ],
      links: [
        { from: "mobile", to: "wifi", label: "UDP/443 (Wi-Fi)" },
        { from: "wifi", to: "cdn", label: "主経路" },
        { from: "mobile", to: "cell", label: "UDP/443 (5G切替先)", dashed: true },
        { from: "cell", to: "cdn", label: "マイグレーション経路", dashed: true }
      ],
      steps: [
        {
          shortLabel: "QUIC Initial",
          title: "1往復で接続＋TLS 1.3鍵交換を同時開始（TCPハンドシェイク不要！）",
          mode: "encrypt",
          modeLabel: "🔐 統合ハンドシェイク",
          description:
            "従来のHTTPSは「TCP確立（1 RTT）＋ TLS確立（1 RTT）= 2 RTT」かかりましたが、QUICはUDP上の1発目のパケット（QUIC Initial）に TLS 1.3 ClientHello と Connection ID（CID）を同梱して送信します。",
          insightTitle: "なぜUDPを使うのか？",
          insight:
            "OSカーネルや世界中の古いミドルボックス（ルータ/FW）に固定化されたTCPを書き換えるのは困難なため、UDPの上に新しいトランスポート層＋TLS 1.3を丸ごと実装しました。",
          packets: [
            { from: "mobile", to: "wifi", label: "QUIC Initial (CID=a9f1 + TLS Hello)", style: "encrypt" },
            { from: "wifi", to: "cdn", label: "QUIC Initial (CID=a9f1 + TLS Hello)", style: "encrypt", delay: 0.45 }
          ],
          activeNodes: ["mobile", "cdn"],
          nodeStates: {
            mobile: { text: "CID=a9f1 生成", tone: "enc" },
            wifi: { text: "UDP/443 転送", tone: "route" },
            cdn: { text: "1-RTT鍵＋証明書準備", tone: "enc" }
          },
          wiretap: {
            exposed: false,
            summary: "QUIC Initialパケット自体も初期鍵で難読化され、以降のパケット番号やACKフラグまで暗号化される"
          },
          layers: [
            { layer: "L4", name: "UDP", fields: [{ k: "Port", v: "53010 → 443 (UDP)" }] },
            { layer: "L4/L7", name: "QUIC Initial + TLS 1.3", encrypted: true, changed: true, fields: [{ k: "DCID", v: "0xa9f18c2e (Connection ID)", diff: true }, { k: "CRYPTO Frame", v: "TLS 1.3 ClientHello + KeyShare", cipher: true }] }
          ]
        },
        {
          shortLabel: "1-RTT確立",
          title: "CDN応答で即座に暗号化確立（さらに次回は 0-RTT で即時データ送信可能）",
          mode: "encrypt",
          modeLabel: "🔒 1-RTT TLS 1.3 確立",
          description:
            "CDNから ServerHello・暗号化証明書・Finished が1往復で返却され、即座に HTTP/3 の高速暗号化トンネルが完成します。トランスポート制御情報（ACKやパケット番号）まで暗号化されるため、経路上のルータによる干渉（ossification）も防ぎます。",
          insightTitle: "ヘッダ保護（Header Protection）",
          insight:
            "TCPではシーケンス番号やWindowサイズが丸見えでしたが、QUICはそれらも暗号化します。経路上の装置から見えるのはほぼ「宛先IP・UDP 443・Connection ID」だけです。",
          tunnels: [{ from: "mobile", to: "cdn", label: "QUIC + TLS 1.3 暗号化トンネル" }],
          packets: [
            { from: "cdn", to: "wifi", label: "🔒 QUIC Handshake + 1-RTT Keys", style: "encrypt" },
            { from: "wifi", to: "mobile", label: "🔒 QUIC Handshake + 1-RTT Keys", style: "encrypt", delay: 0.45 }
          ],
          activeNodes: ["cdn", "mobile"],
          nodeStates: {
            mobile: { text: "HTTP/3 1-RTT確立!", tone: "enc" },
            cdn: { text: "AES-GCM暗号化開始", tone: "enc" }
          },
          wiretap: {
            exposed: false,
            summary: "盗聴者視点: UDP/443の暗号化パケットのみ。ペイロードもTCP相当の制御ヘッダも不可視"
          },
          layers: [
            { layer: "L4+", name: "QUIC Short Header", encrypted: true, fields: [{ k: "Packet Number", v: "[暗号化保護済]", cipher: true }, { k: "Payload", v: "TLS 1.3 AEAD 暗号化フレーム", cipher: true }] }
          ]
        },
        {
          shortLabel: "独立ストリーム",
          title: "複数ファイルを独立ストリームで並列転送 → パケットロスでも他を止めない！",
          mode: "route",
          modeLabel: "⚡ HOLブロッキング解消",
          description:
            "Stream 0（HTML）・Stream 4（CSS）・Stream 8（画像）を同時送信中、Stream 4 のパケットだけ無線区間で損失（ロス）しました。TCP（HTTP/2）なら全ストリームが再送待ちでフリーズしますが、QUICは Stream 0 と 8 を止めずに即座に画面描画を続行します！",
          insightTitle: "HTTP/2 の弱点「TCP層の Head-of-Line ブロッキング」を克服",
          insight:
            "HTTP/2は1本のTCPストリームに複数ファイルを詰めるため、1パケット失われると後続の全ファイルが待たされます。QUICはストリームごとに独立した再送を行うため、不安定なモバイル回線で劇的に高速化します。",
          tunnels: [{ from: "mobile", to: "cdn", label: "独立マルチストリーム" }],
          packets: [
            { from: "cdn", to: "mobile", label: "🔒 Stream 0 (HTML) OK", style: "encrypt", curveOffset: -30 },
            { from: "cdn", to: "wifi", label: "× Stream 4 (CSS) Lost!", style: "plain", lost: true },
            { from: "cdn", to: "mobile", label: "🔒 Stream 8 (Image) OK", style: "encrypt", curveOffset: 30 }
          ],
          activeNodes: ["cdn", "mobile"],
          nodeStates: {
            mobile: { text: "HTML/画像 即描画! CSSのみ再送待ち", tone: "enc" },
            wifi: { text: "Stream 4 ロス発生", tone: "plain" },
            cdn: { text: "Stream 4 のみ個別再送", tone: "route" }
          },
          wiretap: {
            exposed: false,
            summary: "暗号化された独立ストリーム転送（ロスしたStream 4のみを局所的に再送）"
          },
          layers: [
            { layer: "L7", name: "HTTP/3 Streams", encrypted: true, changed: true, fields: [{ k: "Stream 0 (HTML)", v: "受信完了 → 即パース", cipher: true }, { k: "Stream 4 (CSS)", v: "パケットロス → 個別再送中", warn: true }, { k: "Stream 8 (Image)", v: "ブロックされず受信完了！", cipher: true }] }
          ]
        },
        {
          shortLabel: "Wi-Fi→5G移動",
          title: "外出してWi-Fiが切断 → 5G回線（新IP）へ切り替わっても接続が切れない！",
          mode: "encrypt",
          modeLabel: "📱 コネクションマイグレーション",
          description:
            "家の外に出てWi-Fiが切れ、スマホのIPアドレスが 192.168.1.25 → 100.64.88.12（5G）に変わりました。TCPはIPが変わると即座に接続断になりますが、QUICはパケット内の「Connection ID = a9f1」で同一セッションと認識するため、動画や通話が1秒も途切れず継続します！",
          insightTitle: "IPアドレスとセッションIDの分離という革命",
          insight:
            "TCPは「送信元IP＋ポート＋宛先IP＋ポート」の4つ組で接続を識別するためIP変更に弱いのですが、QUICは独立した Connection ID（CID）で識別し、PATH_CHALLENGE で新経路の正当性を確認してシームレスに移行します。",
          downLinks: [{ from: "mobile", to: "wifi" }, { from: "wifi", to: "cdn" }],
          tunnels: [{ from: "mobile", to: "cdn", label: "5G経由へ無停止マイグレーション (CID=a9f1)" }],
          packets: [
            { from: "mobile", to: "cell", label: "🔒 5G新IP + CID=a9f1 (継続)", style: "encrypt" },
            { from: "cell", to: "cdn", label: "🔒 CID=a9f1 同一セッション認識!", style: "encrypt", delay: 0.45 }
          ],
          activeNodes: ["mobile", "cell", "cdn"],
          nodeStates: {
            mobile: { text: "5Gへ無停止切替 (CID維持)", tone: "enc" },
            wifi: { text: "× Wi-Fi 圏外", tone: "plain" },
            cell: { text: "5G新IP: 100.64.88.12", tone: "route" },
            cdn: { text: "CID=a9f1 継続確認 OK!", tone: "enc" }
          },
          wiretap: {
            exposed: false,
            summary: "新IP(100.64.88.12)からの暗号化パケットをCIDで認証し、TLS再ハンドシェイク無しで通信継続"
          },
          layers: [
            { layer: "L3", name: "IPv4 (IPアドレス変化)", changed: true, fields: [{ k: "Src IP", v: "100.64.88.12 (Wi-Fiから5Gへ変化)", diff: true }] },
            { layer: "L4+", name: "QUIC Connection Migration", encrypted: true, changed: true, fields: [{ k: "Connection ID", v: "0xa9f18c2e (不変のため接続維持!)", cipher: true }, { k: "Validation", v: "PATH_CHALLENGE / PATH_RESPONSE OK", diff: true }] }
          ]
        }
      ]
    },

    /* ======================================================================
       8. ARP & DHCP（LAN接続から最初の1パケットが飛ぶまで）
       ====================================================================== */
    {
      id: "arp-dhcp",
      category: "basic",
      categoryLabel: "名前解決・基本",
      name: "DHCP ＆ ARP（LAN参加〜通信準備）",
      shortName: "DHCP & ARP",
      subtitle: "PCをLANに繋いだ瞬間、IP自動取得（DORA）からMAC解決まで",
      rfc: "RFC 2131 (DHCP) / RFC 826 (ARP)",
      layersTag: ["L2 ARP", "L7 DHCP", "Broadcast"],
      transport: "DHCP: UDP 67/68 / ARP: Ethernet L2",
      port: "67 / 68 (UDP)",
      encryptionSummary: "標準は平文＆無認証（企業LANではDHCP Snooping / DAIでなりすまし防御）",
      routingSummary: "同一LAN（ブロードキャストドメイン）内でのみ動作し、ルータを越えない",
      rttCost: "DHCP 2 RTT + ARP 1 RTT",
      badges: [
        { text: "ブロードキャスト", tone: "rt" },
        { text: "L2 MAC解決", tone: "rt" }
      ],
      nodes: [
        { id: "newpc", x: 110, y: 170, title: "新規接続PC", ip: "IP: 未設定 (0.0.0.0)\nMAC: 11:22:33", icon: "laptop" },
        { id: "sw", x: 385, y: 170, title: "L2 スイッチ", ip: "ブロードキャスト拡散", icon: "router" },
        { id: "dhcp", x: 740, y: 76, title: "DHCP サーバ", ip: "192.168.1.254\nMAC: DD:EE:01", icon: "server" },
        { id: "gw", x: 740, y: 170, title: "デフォルトGW", ip: "192.168.1.1\nMAC: AA:BB:CC", icon: "router" },
        { id: "other", x: 740, y: 266, title: "他のPC", ip: "192.168.1.20\nMAC: 99:88:77", icon: "laptop" }
      ],
      links: [
        { from: "newpc", to: "sw", label: "LANケーブル / Wi-Fi" },
        { from: "sw", to: "dhcp", label: "Port 1" },
        { from: "sw", to: "gw", label: "Port 2" },
        { from: "sw", to: "other", label: "Port 3" }
      ],
      steps: [
        {
          shortLabel: "1. Discover",
          title: "DHCP Discover（D）：「誰かIPアドレスを貸して！」とLAN全員へブロードキャスト",
          mode: "plain",
          modeLabel: "📡 ブロードキャスト",
          description:
            "LANに繋いだ直後のPCは自分のIPもDHCPサーバのIPも知りません。そのため送信元 0.0.0.0、宛先 255.255.255.255（FF:FF:FF:FF:FF:FF）でLAN内の全機器へ一斉送信します。",
          insightTitle: "DHCPの4ステップは頭文字で「DORA」と覚える",
          insight:
            "Discover（探索）→ Offer（提案）→ Request（要求）→ Acknowledge（承認）の4段階（DORA）でIP・サブネットマスク・デフォルトGW・DNSサーバを一括自動設定します。",
          packets: [
            { from: "newpc", to: "sw", label: "DHCP Discover (Broadcast)", style: "plain" },
            { from: "sw", to: "dhcp", label: "Broadcast拡散", style: "plain", delay: 0.4 },
            { from: "sw", to: "gw", label: "Broadcast拡散", style: "plain", delay: 0.4 },
            { from: "sw", to: "other", label: "Broadcast拡散", style: "plain", delay: 0.4 }
          ],
          activeNodes: ["newpc", "sw", "dhcp"],
          nodeStates: {
            newpc: { text: "IPなし → 全員に探索", tone: "plain" },
            sw: { text: "全ポートへフラッディング", tone: "route" },
            dhcp: { text: "空きIPをプールから選択", tone: "route" },
            other: { text: "対象外のため無視", tone: "plain" }
          },
          wiretap: {
            exposed: true,
            summary: "L2 Broadcast FF:FF:FF:FF:FF:FF | SrcIP=0.0.0.0 DstIP=255.255.255.255 UDP 68→67"
          },
          layers: [
            { layer: "L2", name: "Ethernet Broadcast", changed: true, fields: [{ k: "Dst MAC", v: "FF:FF:FF:FF:FF:FF (全員宛て)", warn: true }] },
            { layer: "L3", name: "IPv4", fields: [{ k: "Src → Dst IP", v: "0.0.0.0 → 255.255.255.255" }] },
            { layer: "L7", name: "DHCP Discover", fields: [{ k: "Client MAC", v: "11:22:33" }] }
          ]
        },
        {
          shortLabel: "2. Offer",
          title: "DHCP Offer（O）：サーバが「192.168.1.50 を使っていいよ」と提案",
          mode: "route",
          modeLabel: "🧭 IPリース提案",
          description:
            "DHCPサーバが空きプールから 192.168.1.50 を選び、サブネットマスク（/24）・デフォルトGW（192.168.1.1）・DNSサーバ・貸出期間（Lease Time）をセットにして提案します。",
          insightTitle: "不正DHCPサーバ対策（DHCP Snooping）",
          insight:
            "もし悪意あるPCが偽のDHCP Offerを先に返すと通信を乗っ取られるため、企業スイッチでは正規ポート以外からのDHCP Offerを遮断する「DHCP Snooping」が有効化されます。",
          packets: [
            { from: "dhcp", to: "sw", label: "DHCP Offer: 192.168.1.50", style: "route" },
            { from: "sw", to: "newpc", label: "DHCP Offer: 192.168.1.50", style: "route", delay: 0.45 }
          ],
          activeNodes: ["dhcp", "newpc"],
          nodeStates: {
            newpc: { text: "提案受信 (192.168.1.50)", tone: "route" },
            dhcp: { text: ".1.50 を仮予約", tone: "route" }
          },
          wiretap: {
            exposed: true,
            summary: "DHCP Offer: YourIP=192.168.1.50 Mask=/24 GW=192.168.1.1 DNS=8.8.8.8"
          },
          layers: [
            { layer: "L7", name: "DHCP Offer", changed: true, fields: [{ k: "Offered IP", v: "192.168.1.50 / 255.255.255.0", diff: true }, { k: "Router (GW)", v: "192.168.1.1", diff: true }, { k: "Lease Time", v: "86400 sec (24時間)" }] }
          ]
        },
        {
          shortLabel: "3. Request & Ack",
          title: "DHCP Request（R）→ Ack（A）：IPアドレス正式割り当て完了！",
          mode: "encrypt",
          modeLabel: "✓ IP設定完了",
          description:
            "PCが「192.168.1.50 を借ります！」と正式に Request を送り、DHCPサーバが Ack（承認）を返すことでPCのネットワーク設定が完了します。",
          insightTitle: "まだデフォルトGWの「MACアドレス」を知らない！",
          insight:
            "DHCPで分かったのはGWのIPアドレス（192.168.1.1）だけです。イーサネット上でフレームを届けるにはMACアドレスが必要なため、直後に ARP が走ります。",
          packets: [
            { from: "newpc", to: "dhcp", label: "DHCP Request (.1.50希望)", style: "route" },
            { from: "dhcp", to: "newpc", label: "DHCP Ack (確定!)", style: "encrypt", delay: 0.48 }
          ],
          activeNodes: ["newpc", "dhcp"],
          nodeStates: {
            newpc: { text: "IP確定: 192.168.1.50", tone: "enc" },
            dhcp: { text: "リース台帳へ登録", tone: "enc" }
          },
          wiretap: {
            exposed: true,
            summary: "DHCP Ack完了：PCに 192.168.1.50/24・GW 192.168.1.1 が正式設定"
          },
          layers: [
            { layer: "L7", name: "DHCP Ack", changed: true, fields: [{ k: "Assigned IP", v: "192.168.1.50", diff: true }, { k: "Default GW", v: "192.168.1.1" }] }
          ]
        },
        {
          shortLabel: "4. ARP Request",
          title: "ARP Request：「192.168.1.1 のMACアドレスを持つ機器は誰？」",
          mode: "plain",
          modeLabel: "📡 L2 ブロードキャスト",
          description:
            "PCが外部へ通信しようとして、まずデフォルトGW（192.168.1.1）のMACアドレスを調べるため、LAN全体へ ARP Request をブロードキャスト送信します。",
          insightTitle: "ARPはL2（同一LAN）内だけで完結する",
          insight:
            "ARPはIPヘッダを持たずイーサネットフレームに直接載るため、ルータを越えて外部ネットワークに届くことはありません（IPv6ではARPに代わり NDP が使われます）。",
          packets: [
            { from: "newpc", to: "sw", label: "ARP: Who has 192.168.1.1?", style: "plain" },
            { from: "sw", to: "dhcp", label: "ARP Broadcast", style: "plain", delay: 0.4 },
            { from: "sw", to: "gw", label: "ARP Broadcast", style: "plain", delay: 0.4 },
            { from: "sw", to: "other", label: "ARP Broadcast", style: "plain", delay: 0.4 }
          ],
          activeNodes: ["newpc", "sw", "gw"],
          nodeStates: {
            newpc: { text: "GWのMACを探索中", tone: "plain" },
            gw: { text: "自分のIPだ！応答準備", tone: "route" },
            other: { text: "自分宛てでない→破棄", tone: "plain" }
          },
          wiretap: {
            exposed: true,
            summary: "L2 ARP Request (Broadcast): Who has 192.168.1.1? Tell 192.168.1.50 (11:22:33)"
          },
          layers: [
            { layer: "L2", name: "Ethernet + ARP", changed: true, fields: [{ k: "EtherType", v: "0x0806 (ARP)" }, { k: "Dst MAC", v: "FF:FF:FF:FF:FF:FF", warn: true }, { k: "Target IP", v: "192.168.1.1 (MAC=00:00:00)", diff: true }] }
          ]
        },
        {
          shortLabel: "5. ARP Reply",
          title: "ARP Reply：デフォルトGWがユニキャストで自分のMAC（AA:BB:CC）を返答",
          mode: "encrypt",
          modeLabel: "✓ ARPキャッシュ登録",
          description:
            "192.168.1.1 であるデフォルトGWだけが、PC（11:22:33）宛てのユニキャストで「192.168.1.1 は私（MAC: AA:BB:CC）です」と返答します。PCはこれをARPキャッシュ表に保存し、ついにインターネット通信を開始できる状態になります！",
          insightTitle: "ARPスプーフィング（キャッシュポイズニング）攻撃",
          insight:
            "ARPはリクエストしていなくても応答を信じてしまう設計のため、攻撃者が「192.168.1.1は自分のMACだ」と偽のARP Replyを送り続けると中間者攻撃が成立します（対策：Dynamic ARP Inspection）。",
          packets: [
            { from: "gw", to: "sw", label: "ARP Reply: .1.1 is AA:BB:CC", style: "encrypt" },
            { from: "sw", to: "newpc", label: "ARP Reply: .1.1 is AA:BB:CC", style: "encrypt", delay: 0.45 }
          ],
          activeNodes: ["gw", "newpc"],
          nodeStates: {
            newpc: { text: "ARP表登録済 → 通信可能!", tone: "enc" },
            gw: { text: "ユニキャスト応答済", tone: "enc" }
          },
          wiretap: {
            exposed: true,
            summary: "L2 ARP Reply (Unicast): 192.168.1.1 is at AA:BB:CC → PCのARPテーブル更新"
          },
          layers: [
            { layer: "L2", name: "Ethernet + ARP Reply", changed: true, fields: [{ k: "Dst MAC", v: "11:22:33 (Unicast)" }, { k: "Sender IP → MAC", v: "192.168.1.1 → AA:BB:CC", diff: true }] }
          ],
          stateTable: {
            title: "新規接続PC ARPキャッシュテーブル（更新後）",
            headers: ["IPアドレス", "MACアドレス", "種別"],
            rows: [
              { cells: ["192.168.1.1 (GW)", "AA:BB:CC", "Dynamic (登録完了)"], highlight: "enc" }
            ]
          }
        }
      ]
    }
  ];

  /* ========================================================================
     Section 2: 暗号化とルーティングはどこで起きる？ (TCP/IP 4層 × OSI 7層)
     ======================================================================== */
  const OSI_LAYERS = [
    {
      id: "l7",
      code: "L7 (OSI 5-7)",
      name: "アプリケーション層",
      sub: "HTTP/2・HTTP/3・DNS・TLS・OAuth 2.0・BGP",
      roles: [
        { text: "TLS暗号化の主戦場", tone: "enc" },
        { text: "ユーザー認証", tone: "auth" }
      ],
      summary:
        "ユーザーが触れるWeb・メール・API・名前解決を担う層です。HTTPS（TLS 1.3）やDoH、SSH、OAuth 2.0/OIDCなどの現代の暗号化・本人認証の大半はここで完結します。",
      encryption:
        "★ 最も一般的な暗号化地点：TLS 1.3 が HTTP や DNS (DoH) のペイロードを丸ごと AES-GCM / ChaCha20 で暗号化します。URLパス・Cookie・パスワード・レスポンス本文は経路上のルータから完全に隠されます。",
      routing:
        "この層ではIPパケットの転送は行いませんが、BGP（経路情報の交換）やHTTPリバースプロキシ／CDNによるアプリ層ロードバランシングが行われます。",
      rewrite: "エンドツーエンドで不変（リバースプロキシやWAFでTLS終端する場合を除く）。",
      protocols: ["HTTPS / TLS 1.3", "HTTP/2 & HTTP/3", "DNS / DoH", "OAuth 2.0 / OIDC", "SSH", "BGP-4"]
    },
    {
      id: "l4",
      code: "L4",
      name: "トランスポート層",
      sub: "TCP・UDP・QUIC（ポート番号・到達保証）",
      roles: [
        { text: "ポート識別", tone: "rt" },
        { text: "QUIC暗号化統合", tone: "enc" }
      ],
      summary:
        "同じIPアドレス上のどのアプリケーション（Web=443、DNS=53、SSH=22など）へデータを渡すかをポート番号で振り分け、TCPやQUICが順序保証・再送制御・輻輳制御を行います。",
      encryption:
        "TCP/UDPヘッダ（ポート番号・フラグ等）は原則平文です。ただし次世代の QUIC（HTTP/3）はトランスポート層に TLS 1.3 を統合しており、パケット番号やACK情報まで暗号化します。",
      routing:
        "家庭用ルータの NAPT（ポート変換）やファイアウォール、L4ロードバランサがこの層のポート番号を参照・書き換えします。",
      rewrite: "NAPT通過時に送信元ポート番号が書き換わります。通常のISPルータは書き換えません。",
      protocols: ["TCP (3-Way Handshake)", "UDP", "QUIC (RFC 9000)", "Port Numbers", "NAPT"]
    },
    {
      id: "l3",
      code: "L3",
      name: "インターネット（ネットワーク）層",
      sub: "IPv4・IPv6・ICMP・OSPF・IPsec / WireGuard",
      roles: [
        { text: "ルーティングの中核", tone: "rt" },
        { text: "VPN暗号化", tone: "enc" }
      ],
      summary:
        "世界中のネットワークを越えて「送信元から最終宛先まで」パケットを届ける層です。ルータは宛先IPアドレスだけを見てルーティングテーブル（最長プレフィックス一致）を引き、次のルータへ転送します。",
      encryption:
        "通常のIPパケットは平文ですが、IPsec や WireGuard などの L3 VPN を使うと、元のIPパケット全体を暗号化して新しいIPヘッダで包む（トンネリング）ことができます。",
      routing:
        "★ ルーティングが起きる主役層！各ルータがLPMでネクストホップを決定し、TTLを1減算して転送します。OSPFやBGPが作った経路表がここで参照されます。",
      rewrite: "TTLはホップごとに -1。通常のIP転送ではSrc/Dst IPは不変ですが、NAT/NAPT境界ではプライベートIP↔グローバルIPが書き換わります。",
      protocols: ["IPv4 / IPv6", "ICMP (ping/traceroute)", "OSPF", "NAT / NAPT", "IPsec / WireGuard"]
    },
    {
      id: "l2",
      code: "L2 (OSI 1-2)",
      name: "ネットワークインタフェース層",
      sub: "Ethernet・Wi-Fi (WPA3)・MACアドレス・ARP・L2スイッチ",
      roles: [
        { text: "ホップ毎にMAC書換", tone: "rt" },
        { text: "Wi-Fi区間暗号化", tone: "enc" }
      ],
      summary:
        "ケーブルや電波で直接つながった「隣の機器（1ホップ先）」へフレームを運ぶ層です。L2スイッチはMACアドレステーブルを使ってLAN内の該当ポートへフレームを届けます。",
      encryption:
        "Wi-Fi（WPA3-SAE）や MACsec は、このL2の無線・有線区間だけを暗号化します。ただしルータを越えた先のインターネット区間までは保護しないため、HTTPS(TLS)との併用が必須です。",
      routing:
        "ルータを越える「ルーティング」は行わず、同一LAN内での「スイッチング」と ARP による IP→MAC 解決を担当します。",
      rewrite: "★ ルータを1台通過するたびに、送信元MAC・宛先MACともに完全に書き換わります！",
      protocols: ["Ethernet (IEEE 802.3)", "Wi-Fi / WPA3", "MAC Address", "ARP / NDP", "VLAN (802.1Q)"]
    }
  ];

  /* ========================================================================
     Section 4: プロトコル理解度チェック 10問クイズ
     ======================================================================== */
  const QUIZ_QUESTIONS = [
    {
      q: "家庭用ルータやISPコアルータをパケットが通過するとき、通常「毎ホップ書き換わる」ものはどれ？",
      options: [
        "宛先IPアドレスとポート番号",
        "送信元・宛先MACアドレスとIPのTTL",
        "TLSで暗号化されたHTTPヘッダ",
        "TCPのシーケンス番号"
      ],
      answer: 1,
      explain:
        "ルータはL2フレームを剥がして次ホップ用に作り直すため、通過ごとにMACアドレスが書き換わり、無限ループ防止のためTTLが1ずつ減算されます。宛先IPアドレスは最終目的地まで変わりません。",
      protocolId: "ip-routing"
    },
    {
      q: "TLS 1.3（HTTPS）のハンドシェイクにおいて、暗号化が開始されるタイミングはいつ？",
      options: [
        "TCP 3ウェイハンドシェイクのSYNパケットから",
        "ClientHello の最初から（SNIも含め常に暗号化）",
        "ServerHello で鍵シェアを交換した直後（証明書やFinishedから既に暗号化）",
        "HTTPレスポンスの200 OKが返ってから"
      ],
      answer: 2,
      explain:
        "TLS 1.3では ClientHello と ServerHello でECDHEの一時公開鍵を交換した瞬間に共通鍵を導出し、直後のサーバ証明書（Certificate）から既に暗号化されます。なおSNIは通常ClientHelloに平文で含まれます。",
      protocolId: "tls13"
    },
    {
      q: "標準のDNS（UDP/53）におけるプライバシー上の課題を解決し、クライアント〜キャッシュDNS間をHTTPSで暗号化する技術は？",
      options: ["DNSSEC", "DoH (DNS over HTTPS)", "ARP", "SNAT"],
      answer: 1,
      explain:
        "DoH（RFC 8484）はDNSクエリをHTTPS（TLS/443）で包むことで、公衆Wi-Fiや経路上の盗聴・改ざんを防ぎます。なおDNSSECは暗号化ではなく「応答の改ざん検知（署名検証）」の仕組みです。",
      protocolId: "dns"
    },
    {
      q: "ルータのルーティングテーブルで、宛先IP 93.184.216.34 に対して複数のエントリが一致した場合、どれが採用される？",
      options: [
        "0.0.0.0/0（デフォルトルート）が最優先",
        "プレフィックス長（サブネットマスク長）が最も長いルート（最長プレフィックス一致）",
        "最初に登録されたルート",
        "ランダムに選んで負荷分散する"
      ],
      answer: 1,
      explain:
        "IPルーティングの基本原則は「最長プレフィックス一致（LPM: Longest Prefix Match）」です。/0 や /16 より具体的な /24 が優先されます。",
      protocolId: "ip-routing"
    },
    {
      q: "TCPの3ウェイハンドシェイクで、クライアントが seq=1000 でSYNを送ったとき、サーバが返す SYN-ACK の ACK番号はいくつ？",
      options: ["1000", "1001", "0", "1460"],
      answer: 1,
      explain:
        "SYNフラグはシーケンス番号を1消費します。サーバは「1000を受信したので次は1001を期待している」という意味で ACK=1001 を返します。",
      protocolId: "tcp"
    },
    {
      q: "異なるISPや組織（AS：自律システム）の間で経路情報を交換し、障害時に自動迂回させるプロトコルは？",
      options: ["OSPF", "BGP-4", "ARP", "DHCP"],
      answer: 1,
      explain:
        "AS間（組織間）の経路制御は EGP である BGP-4（TCP/179）が担います。AS_PATHでループを防ぎつつ最適経路を選び、障害時は WITHDRAW で迂回経路へ切り替えます。OSPFは主にAS内部（IGP）で使われます。",
      protocolId: "bgp-ospf"
    },
    {
      q: "OAuth 2.0 認可コードフローで、リダイレクト時に「認可コード」を横取りされても不正なトークン交換を防ぐ仕組みは？",
      options: ["PKCE (code_verifier / code_challenge)", "TTL減算", "ARPキャッシュ", "SYN Cookie"],
      answer: 0,
      explain:
        "PKCE（RFC 7636）では、認可要求時にハッシュ値（code_challenge）を渡し、トークン交換時に元の乱数（code_verifier）を提示させることで、認可コードを盗んだ攻撃者のなりすましを完全に防ぎます。",
      protocolId: "oauth2"
    },
    {
      q: "HTTP/3（QUIC）が、スマホのWi-Fiから5Gへ切り替わってIPアドレスが変わっても接続を維持できる理由は？",
      options: [
        "TCPのポート番号を固定するから",
        "IPアドレスではなくパケット内の Connection ID（CID）で接続を識別するから",
        "ブロードキャストで全基地局に同時送信するから",
        "DNSキャッシュのTTLを無期限にするから"
      ],
      answer: 1,
      explain:
        "QUICは接続の識別にIPアドレスではなく独立した Connection ID（CID）を使用するため、ネットワーク切替時にも再接続せずに通信を継続できます（コネクションマイグレーション）。",
      protocolId: "quic"
    },
    {
      q: "LANに新しく繋いだPCが、IPアドレスをまだ持っていない状態で最初に送るDHCPメッセージと宛先は？",
      options: [
        "DHCP Offer をユニキャストで送信",
        "DHCP Discover をブロードキャスト（255.255.255.255）で送信",
        "ARP Reply をデフォルトGWへ送信",
        "DNS Query をルートサーバへ送信"
      ],
      answer: 1,
      explain:
        "DHCPは Discover → Offer → Request → Ack（DORA）の順に進みます。最初はDHCPサーバのIPを知らないため、ブロードキャストでLAN全体へ探索します。",
      protocolId: "arp-dhcp"
    },
    {
      q: "JWT（JSON Web Token / JWS形式のIDトークン）に関する正しい説明はどれ？",
      options: [
        "ペイロードは常にAES暗号化されており、鍵がないと中身を読めない",
        "ペイロードはBase64URLエンコードのため誰でも読めるが、電子署名により改ざんを検知できる",
        "ルータのL2スイッチングに使われる",
        "UDP 53番ポートでのみ送信できる"
      ],
      answer: 1,
      explain:
        "標準的な署名付きJWT（JWS）は暗号化ではなく「電子署名による改ざん防止と発行元証明」が目的です。機密性の高いパスワード等はペイロードに入れず、通信自体はTLSで保護します。",
      protocolId: "oauth2"
    }
  ];

  global.PROTOCOL_ATLAS_DATA = {
    PROTOCOLS,
    OSI_LAYERS,
    QUIZ_QUESTIONS
  };
})(window);
