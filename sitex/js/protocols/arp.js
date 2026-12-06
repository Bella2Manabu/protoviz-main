PV.register({
  "id": "expense-approval",
  "name": "経費精算フロー",
  "title": "申請から振込完了までの社内処理",
  "group": "経理・総務業務",
  "layerLabel": "社内規定 v2.4 · 所要目安 3営業日",
  "overview": {
    "full": "経費精算ワークフロー",
    "description": "社員が立替経費を申請してから、上長承認・経理確認を経て給与口座へ振り込まれるまでの一連の流れです。",
    "facts": [
      ["対象者", "全社員"],
      ["使用システム", "SharePoint 申請フォーム / 会計システム"],
      ["締切日", "毎月25日"]
    ]
  },
  "nodes": {
    "emp": { "label": "申請者", "sub": "一般社員", "x": 120, "y": 190, "icon": "building" },
    "sp":  { "label": "SharePoint", "sub": "承認基盤", "x": 380, "y": 190, "icon": "server" },
    "mgr": { "label": "部門長", "sub": "一次承認", "x": 640, "y": 110, "icon": "pc" },
    "acc": { "label": "経理担当", "sub": "最終確認", "x": 640, "y": 280, "icon": "pc" }
  },
  "links": [["emp", "sp"], ["sp", "mgr"], ["sp", "acc"]],
  "groups": [
    { "label": "承認プロセス領域", "x": 510, "y": 30, "w": 260, "h": 330 }
  ],
  "height": 380,
  "lifelines": ["emp", "mgr", "acc"],
  "legend": [
    ["gray", "システム・端末内処理"],
    ["amber", "申請・差し戻し"],
    ["teal", "承認・完了通知"],
    ["blue", "データ連携"]
  ],
  "steps": [
    {
      "title": "経費申請の提出",
      "desc": "申請者が領収書を添付してSharePointフォームから申請します。",
      "detail": "金額が5万円以上の場合は、部門長に加えて経理部の事前確認フラグが自動で付与されます。",
      "facts": [["必要書類", "領収書PDF"], ["ステータス変化", "下書き → 承認待ち"]],
      "state": { "emp": "申請提出済", "mgr": "承認待ちタスク発生" },
      "events": [
        {
          "kind": "pkt",
          "from": "emp",
          "to": "mgr",
          "color": "amber",
          "label": "経費申請データ送信",
          "text": "申請ID: EXP-2026-001\n金額: 12,500円（交通費）\n添付: receipt_01.pdf"
        },
        {
          "kind": "local",
          "from": "mgr",
          "color": "gray",
          "label": "内容・規定チェック",
          "text": "旅費交通費規程に基づき、経路と領収書の金額が一致しているか確認します。"
        }
      ]
    }
  ],
  "outro": {
    "title": "精算プロセスのポイント",
    "text": "すべての承認履歴はSharePointリストに監査ログとして自動保存されます。",
    "points": [
      "領収書の添付漏れがあるとフォーム送信時にエラーになります",
      "差し戻し時は申請者に自動でメール通知が飛びます"
    ],
    "next": "次は「出張旅費の事前申請フロー」も確認できます。"
  }
});