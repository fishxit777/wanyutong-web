(function () {
  'use strict';
  const copy = [
    {"nav": ["工作情境", "雙語設定", "群組方案", "產業指南"], "areas": ["工廠", "工地", "居家照護", "餐飲", "職場安全"], "langs": ["日文", "印尼文", "英文", "越南文", "韓文", "繁體中文", "簡體中文"], "work": "LINE 群組翻譯", "head0": ["交班剩 12 件，", "下一班接得準嗎？"], "head1": ["集合地點改了，", "大家知道去哪嗎？"], "head2": ["採買交給誰？", "請對方回覆數量。"], "head3": ["燕麥奶用完了，", "能直接換嗎？"], "lead": "用原本的 LINE 群組交代工作。萬語通翻譯訊息，同事用自己的話回覆，再一起核對。", "try": "試設這組語言", "guide": "看這篇指南", "start": "第一次用？先看免費加入步驟", "sample": "對話示意", "labels": ["原文", "翻譯示例", "同事回覆大意", "人工核對"], "reply0": "我 15:30 到 B 區，清點 12 件。", "reply1": "明天上午 9 點到東門。", "reply2": "我下午會買兩包紙巾。", "reply3": "先問客人，等確認後再處理。", "checks": ["15:30、B 區、12 件", "明早 9 點、東門", "下午、兩包紙巾", "先問客人"], "see": "群組內的設定結果與譯文，全體成員都看得到。", "pick": "先選語言，再看指令", "which": ["常用語言範例", "要搭配哪一種中文？"], "plain": "在 LINE 群組直接輸入下面的純文字，保留繁體中文指令，免標記成員。", "warn": "雙語設定成功會關閉持續多語。想保留原模式，先傳 @語言 查看。", "verify": "設定後傳 @語言 核對，再試一句。", "quota": "原文和所有指定目標都屬中、英、日、韓時，不計每日額度。其他情況每則原始訊息計 1 則，每日 50 則。", "free": "免費文字翻譯", "plan": "現在進行到哪一步？", "states": ["第一次使用", "已加入，想升級", "已付款，查狀態"], "id": "LINE 官方帳號", "cmd": "群組指令", "s0": ["把萬語通加為 LINE 好友。", "邀請萬語通加入要使用的群組。", "設定雙語，請同事試著回覆一句。"], "s1": ["進入要升級的 LINE 群組，確認萬語通已加入。", "在群組傳 @方案，核對群組、方案、天數與金額。", "只用該群組產生的付款連結。完成後回原群查核。"], "s2": ["回到產生付款連結的群組。", "傳 @群組狀態，核對開通通知、方案與期限。", "若結果不符，請客服查原訂單。勿重複付款或在群組公開交易資料。"], "confirm": "系統收到並驗證付款通知後才會開通。看到付款完成畫面仍需查核。", "reads": "找一篇適合你工作的指南", "read": "閱讀完整指南", "practice": "先想想看", "answer": "展開參考答法", "select": "選取指令"},
    {"nav": ["工作场景", "双语设置", "群组方案", "行业指南"], "areas": ["工厂", "工地", "居家照护", "餐饮", "工作安全"], "langs": ["日语", "印尼语", "英语", "越南语", "韩语", "繁体中文", "简体中文"], "work": "LINE 群组翻译", "head0": ["交班剩 12 件，", "下一班清楚吗？"], "head1": ["集合地点改了，", "大家知道去哪吗？"], "head2": ["采购交给谁？", "请对方回复数量。"], "head3": ["燕麦奶用完了，", "能直接换吗？"], "lead": "在原来的 LINE 群组交代工作。万语通翻译消息，同事用自己的话回复，再一起核对。", "try": "试设这组语言", "guide": "查看这篇指南", "start": "第一次用？先看免费加入步骤", "sample": "对话示例", "labels": ["原文", "翻译示例", "同事回复大意", "人工核对"], "reply0": "我 15:30 到 B 区，清点 12 件。", "reply1": "明天上午 9 点到东门。", "reply2": "我下午会买两包纸巾。", "reply3": "先问客人，等确认后再处理。", "checks": ["15:30、B 区、12 件", "明早 9 点、东门", "下午、两包纸巾", "先问客人"], "see": "群组内的设置结果和译文，所有成员都能看到。", "pick": "先选语言，再看指令", "which": ["常用语言示例", "要配对哪一种中文？"], "plain": "在 LINE 群组直接输入以下纯文本，保留繁体中文指令，无需标记成员。", "warn": "双语设置成功会关闭持续多语。想保留原模式，先发 @語言 查看。", "verify": "设置后发 @語言 核对，再试一句。", "quota": "原文和所有指定目标都属中、英、日、韩时，不计每日额度。其他情况每条原始消息计 1 条，每日 50 条。", "free": "免费文字翻译", "plan": "现在进行到哪一步？", "states": ["首次使用", "已加入，想升级", "已付款，查状态"], "id": "LINE 官方账号", "cmd": "群组指令", "s0": ["将万语通添加为 LINE 好友。", "邀请万语通加入要使用的群组。", "设置双语，让同事试着回复一句。"], "s1": ["进入要升级的 LINE 群组，确认万语通已加入。", "在群组发 @方案，核对群组、方案、天数和金额。", "只用该群组生成的付款链接。完成后回原群核对。"], "s2": ["回到生成付款链接的群组。", "发送 @群組狀態，核对开通通知、方案与期限。", "若结果不符，请联系客服查原订单。请勿重复付款或在群组公开交易资料。"], "confirm": "系统收到并验证付款通知后才会开通。即使看到付款完成页面也要核对。", "reads": "找到与你工作相关的指南", "read": "阅读完整指南", "practice": "先想想看", "answer": "展开参考答案", "select": "选中指令"},
    {"nav": ["Work cases", "Languages", "Group plans", "Guides"], "areas": ["Factory", "Job site", "Home care", "Restaurant", "Workplace safety"], "langs": ["Japanese", "Indonesian", "English", "Vietnamese", "Korean", "Traditional Chinese", "Simplified Chinese"], "work": "Translation in LINE groups", "head0": ["12 items left.", "Is the next shift ready?"], "head1": ["Meeting point moved?", "Check the new gate."], "head2": ["Who’s shopping?", "Check the quantity."], "head3": ["Out of oat milk?", "Ask before swapping."], "lead": "Keep your LINE group. WanyuTong translates your message. Ask a teammate to repeat the key details in their own words.", "try": "Try this pair", "guide": "See the guide", "start": "New here? Start for free", "sample": "Example", "labels": ["Original", "Example translation", "Teammate’s reply, paraphrased", "Check"], "reply0": "I’ll count 12 items in area B at 15:30.", "reply1": "I’ll be at the east gate tomorrow at 9 a.m.", "reply2": "I’ll buy two packs of tissues this afternoon.", "reply3": "I’ll ask the customer and wait for an answer.", "checks": ["15:30 · B · 12 items", "Tomorrow · 09:00 · east gate", "Afternoon · 2 packs of tissues", "Ask the customer first"], "see": "Everyone in the group can see the settings and translations.", "pick": "Choose a language pair", "which": ["Choose a language", "Which written Chinese?"], "plain": "Enter the line below as plain text in your LINE group. Keep the command in Traditional Chinese. No mention needed.", "warn": "A successful two-way setup turns off continuous multilingual mode. Send @語言 to check your current setup first.", "verify": "Send @語言 to verify, then try one sentence.", "quota": "If the source and every target are Chinese, English, Japanese or Korean, the daily quota is unchanged. Otherwise, each original message counts once toward the free limit of 50 a day.", "free": "Free text translation", "plan": "What would you like to do?", "states": ["Start for free", "Upgrade a group", "Check after payment"], "id": "Official LINE ID", "cmd": "Group command", "s0": ["Add WanyuTong as a friend on LINE.", "Invite WanyuTong to your group.", "Choose a language pair and ask a teammate to reply."], "s1": ["Open the LINE group you want to upgrade and check that WanyuTong is in it.", "Send @方案 there. Check the group, plan, term and price.", "Use only the link generated in that group. Return there to check activation."], "s2": ["Return to the group where you got the payment link.", "Send @群組狀態 and check the activation notice, plan and expiry date.", "If they don’t match, ask support to check the order. Don’t pay twice or post payment details in the group."], "confirm": "Activation follows verified payment notification. Check the group even if the payment page says it is complete.", "reads": "Choose a guide for your team", "read": "Read the full guide", "practice": "Try this scenario", "answer": "Show a sample answer", "select": "Select text"},
    {"nav": ["利用場面", "言語設定", "グループプラン", "業種別ガイド"], "areas": ["工場", "建設現場", "在宅介護", "飲食店", "労働安全"], "langs": ["日本語", "インドネシア語", "英語", "ベトナム語", "韓国語", "繁体字中国語", "簡体字中国語"], "work": "LINE グループ翻訳", "head0": ["残り12個。", "次の班に伝わった？"], "head1": ["集合場所が変更に。", "どの門に集まる？"], "head2": ["買い物を頼んだら、", "数量も確認。"], "head3": ["オーツミルクが品切れ。", "替える前に確認。"], "lead": "いつもの LINE グループで万語通がメッセージを翻訳。相手に自分の言葉で要点を返してもらい、一緒に確かめます。", "try": "この組み合わせを試す", "guide": "ガイドを見る", "start": "初めての方へ・無料で始める", "sample": "会話例", "labels": ["原文", "翻訳例", "相手の返事の要点", "確認"], "reply0": "15時30分にBエリアで12個を数えます。", "reply1": "明日の朝9時に東門へ行きます。", "reply2": "午後にティッシュを2パック買います。", "reply3": "まずお客様に伺い、返事を待ちます。", "checks": ["15時30分・B・12個", "明朝9時・東門", "午後・ティッシュ2パック", "先にお客様に確認"], "see": "設定結果と訳文はグループ全員に表示されます。", "pick": "言語を選んでコマンドを確認", "which": ["言語を選ぶ", "組み合わせる中国語を選ぶ"], "plain": "下の繁体字コマンドをそのまま LINE グループに入力します。メンションは不要です。", "warn": "双方向翻訳の設定が完了すると継続多言語モードは解除されます。まず @語言 で現在の設定を確認してください。", "verify": "設定後に @語言 で確認し、一文送ってみましょう。", "quota": "原文とすべての翻訳先が中・英・日・韓の範囲内なら、1日の枠を消費しません。ほかの言語を含む場合は原文1件につき1件、無料で1日50件までです。", "free": "無料のテキスト翻訳", "plan": "今どの段階ですか？", "states": ["初めて使う", "アップグレード", "支払い後の確認"], "id": "LINE 公式アカウント", "cmd": "グループ用コマンド", "s0": ["LINE で万語通を友だちに追加します。", "利用するグループに招待します。", "言語の組み合わせを設定し、相手に一言返してもらいます。"], "s1": ["対象の LINE グループに万語通が参加していることを確認します。", "グループで @方案 を送り、グループ、プラン、日数、金額を確認します。", "そのグループで発行した決済リンクだけを使用し、支払い後に同じグループで確認します。"], "s2": ["決済リンクを発行したグループに戻ります。", "@群組狀態 を送り、有効化の通知、プラン、期限を確認します。", "異なる場合はサポートに注文の確認を依頼します。再度の支払いやグループへの決済情報の投稿は避けてください。"], "confirm": "決済通知を受け取り検証してから有効になります。支払い完了画面が出ても、グループで確認してください。", "reads": "現場に合ったガイドを選ぶ", "read": "ガイドを読む", "practice": "考えてみましょう", "answer": "回答例を確認", "select": "コマンドを選択"},
    {"nav": ["활용 사례", "언어 설정", "그룹 요금제", "현장 가이드"], "areas": ["공장", "건설 현장", "재가 돌봄", "음식점", "산업 안전"], "langs": ["일본어", "인도네시아어", "영어", "베트남어", "한국어", "중국어 번체", "중국어 간체"], "work": "LINE 그룹 번역", "head0": ["남은 수량 12개,", "다음 조도 알고 있나요?"], "head1": ["집합 장소가 바뀌면", "어디로 가야 할까요?"], "head2": ["장보기 부탁 후", "수량을 확인하세요."], "head3": ["귀리 우유가 떨어졌다면", "바꾸기 전에 물어보세요."], "lead": "기존 LINE 그룹에서 WanyuTong이 메시지를 번역해요. 동료가 핵심 내용을 자기 말로 답하면 함께 확인하세요.", "try": "이 언어 조합 보기", "guide": "가이드 보기", "start": "처음이라면 무료로 시작하기", "sample": "예시 대화", "labels": ["원문", "번역 예시", "동료 답변 요약", "확인"], "reply0": "15시 30분에 B구역에서 12개를 셀게요.", "reply1": "내일 오전 9시에 동문으로 갈게요.", "reply2": "오후에 티슈 두 팩을 살게요.", "reply3": "먼저 손님께 여쭤보고 답을 기다릴게요.", "checks": ["15시 30분 · B구역 · 12개", "내일 오전 9시 · 동문", "오후 · 티슈 두 팩", "먼저 손님께 확인"], "see": "그룹의 모든 멤버가 설정 결과와 번역을 볼 수 있어요.", "pick": "언어를 선택하고 명령어 확인하기", "which": ["언어 선택", "중국어 표기 선택"], "plain": "아래 번체 명령어를 그대로 LINE 그룹에 일반 텍스트로 입력하세요. 멤버를 태그할 필요가 없어요.", "warn": "양방향 설정이 완료되면 연속 다국어 모드가 꺼져요. 먼저 @語言 으로 현재 설정을 확인하세요.", "verify": "설정 후 @語言 으로 확인하고 한 문장을 보내 보세요.", "quota": "원문과 모든 번역 대상이 중국어·영어·일본어·한국어에 해당하면 일일 한도에서 차감되지 않아요. 그 외에는 원문당 1건, 무료로 하루 50건까지예요.", "free": "무료 문자 번역", "plan": "어떤 단계인가요?", "states": ["처음 사용", "그룹 업그레이드", "결제 후 확인"], "id": "LINE 공식 계정", "cmd": "그룹 명령어", "s0": ["LINE에서 WanyuTong을 친구로 추가하세요.", "사용할 그룹에 초대하세요.", "언어 쌍을 설정하고 동료에게 답장을 부탁하세요."], "s1": ["업그레이드할 LINE 그룹에 WanyuTong이 있는지 확인하세요.", "해당 그룹에서 @方案 을 보내고 그룹, 요금제, 기간과 금액을 확인하세요.", "그 그룹에서 만든 결제 링크만 사용한 뒤 같은 그룹에서 확인하세요."], "s2": ["결제 링크를 받은 그룹으로 돌아가세요.", "@群組狀態 를 보내고 활성화 알림, 요금제와 만료일을 확인하세요.", "일치하지 않으면 고객센터에 기존 주문 확인을 요청하세요. 재결제하거나 그룹에 결제 정보를 올리지 마세요."], "confirm": "결제 알림을 수신하고 검증한 뒤 활성화돼요. 결제 완료 화면을 봐도 그룹에서 확인하세요.", "reads": "내 현장에 맞는 가이드 찾기", "read": "전체 가이드 보기", "practice": "함께 생각해 보기", "answer": "예시 답변 보기", "select": "명령어 선택"},
    {"nav": ["Situasi kerja", "Atur bahasa", "Paket grup", "Panduan"], "areas": ["Pabrik", "Proyek", "Perawatan di rumah", "Restoran", "Keselamatan kerja"], "langs": ["Jepang", "Indonesia", "Inggris", "Vietnam", "Korea", "Mandarin tradisional", "Mandarin sederhana"], "work": "Terjemahan grup LINE", "head0": ["Tersisa 12 barang.", "Sif berikutnya tahu?"], "head1": ["Titik kumpul berubah.", "Di gerbang mana?"], "head2": ["Siapa yang belanja?", "Pastikan jumlahnya."], "head3": ["Susu oat habis?", "Tanyakan dulu."], "lead": "Gunakan grup LINE yang sudah ada. WanyuTong menerjemahkan pesan. Minta rekan mengulang inti tugas dengan kata-katanya sendiri.", "try": "Coba pasangan ini", "guide": "Baca panduan", "start": "Baru mencoba? Mulai gratis", "sample": "Contoh", "labels": ["Pesan asli", "Contoh terjemahan", "Inti balasan rekan", "Periksa"], "reply0": "Saya akan menghitung 12 barang di area B pukul 15.30.", "reply1": "Besok pukul 09.00 saya ke gerbang timur.", "reply2": "Nanti siang saya beli dua bungkus tisu.", "reply3": "Saya akan bertanya kepada pelanggan dan menunggu jawabannya.", "checks": ["15.30 · B · 12 barang", "Besok · 09.00 · gerbang timur", "Siang · 2 bungkus tisu", "Tanya pelanggan dulu"], "see": "Semua anggota grup dapat melihat hasil pengaturan dan terjemahan.", "pick": "Pilih pasangan bahasa", "which": ["Pilih bahasa", "Pilih tulisan Mandarin"], "plain": "Ketik perintah beraksara Mandarin tradisional ini apa adanya di grup LINE. Tak perlu menandai anggota.", "warn": "Pengaturan dua arah yang berhasil akan menonaktifkan mode multibahasa berkelanjutan. Periksa pengaturan saat ini dengan @語言 terlebih dahulu.", "verify": "Setelah diatur, periksa dengan @語言 lalu coba satu kalimat.", "quota": "Jika sumber dan semua tujuan termasuk bahasa Mandarin, Inggris, Jepang atau Korea, kuota harian tidak berkurang. Jika ada bahasa lain, tiap pesan asli dihitung sekali dari kuota gratis 50 pesan per hari.", "free": "Terjemahan teks gratis", "plan": "Anda sudah sampai di mana?", "states": ["Mulai gratis", "Tingkatkan grup", "Cek setelah membayar"], "id": "Akun LINE resmi", "cmd": "Perintah grup", "s0": ["Tambahkan WanyuTong sebagai teman di LINE.", "Undang WanyuTong ke grup Anda.", "Atur dua bahasa dan minta rekan membalas."], "s1": ["Buka grup LINE yang ingin ditingkatkan dan pastikan WanyuTong sudah bergabung.", "Kirim @方案 di sana. Periksa grup, paket, durasi dan harga.", "Gunakan hanya tautan dari grup itu. Periksa aktivasi di grup yang sama."], "s2": ["Kembali ke grup asal tautan pembayaran.", "Kirim @群組狀態 dan periksa notifikasi aktivasi, paket serta tanggal berakhir.", "Jika tidak sesuai, minta bantuan untuk memeriksa pesanan. Jangan bayar lagi atau bagikan detail pembayaran di grup."], "confirm": "Aktivasi dilakukan setelah notifikasi pembayaran diterima dan diverifikasi. Periksa grup meskipun layar pembayaran menunjukkan transaksi selesai.", "reads": "Pilih panduan untuk tim Anda", "read": "Baca panduan lengkap", "practice": "Coba jawab", "answer": "Lihat contoh jawaban", "select": "Pilih teks"}
  ];
  const articles = [
    [["blog-factory-line-translation.html", "工廠交接怎麼翻：工單、物料與異常確認", "交接最容易漏掉的是工作對象、未完成的數量，以及誰能解除待確認狀態。先固定工單與料號，再請接班人照著來源重述剩餘數量和下一步。", "工單 WO-017 寫「待點收 12 件」，接班人只在 B-02 數到 11 件。能把差額寫成「遺失 1 件」嗎？", "先保留兩個數字。「WO-017，批號 L-03，單上 12 件，B-02 實點 11 件，差 1 件，請班長複核。」複核前保留待點收狀態。數量不同能確認，原因還不能確認。"], ["blog-construction-line-translation.html", "工地多語交辦：作業面、變更通知與到場確認", "多工班最常在樓層、進場口和改期通知上讀到不同版本。把作業面寫到可以在圖面定位，給每次變更可辨認的版本，並請各工班領班回報自己會在哪裡、何時到場。", "領班回覆「收到 v2，10:00 西入口」。時間對了，還缺哪一步？", "請他對照 v2 重述一次完整地點。「B 棟二樓東側 E-02，10:00 在東入口集合。西入口是舊版。」把正確集合點放在前面，再指出作廢項目。集合通知不代表獲准開工。"], ["blog-caregiver-line-translation.html", "家庭看護交接：日常安排、回報與隱私", "家庭群組適合安排採買、探訪與日常交接。先和照顧者約定誰接手、什麼時候回覆，以及哪些事要直接找家屬或專業人員，避免重要內容淹沒在聊天裡。", "交班時，家屬只問「毛巾補了嗎？」早班已洗好 4 條，只有 2 條晾乾。群組該怎麼回？", "「乾毛巾 2 條已放進白櫃，另 2 條還在晾。晚班收乾後請回覆放回幾條。」家屬需要的是現在能拿到的數量，不必附房間照片或被照顧者的資料。"], ["blog-restaurant-foreign-worker-translation.html", "餐飲多語交接：缺料、出餐與過敏原分流", "餐飲尖峰的訊息要能對回訂單和菜品。班前同步停售，尖峰回覆訂單狀態，關班交代未結事項。遇到過敏原詢問，直接交給門店有權核對正式資料的人員。", "南瓜湯暫停接單後，內場只回「T-108 可以出」。另一張 T-112 該怎麼記？", "「T-108 已由內場確認可出。T-112 仍待確認，外場先不承諾出餐時間。新單仍暫停。」三個狀態要分開記，才不會把一張舊單獲准出餐當成全面恢復供應。"], ["blog-foreign-worker-safety-law.html", "外籍員工工安溝通：用多語交代風險、停止條件與理解確認", "班前先說清楚「在哪裡、什麼情況要停、要找誰」。請每位受影響的人重述這三點，帶班者才能發現漏讀、翻譯偏差或不同班別收到舊版本。", "現場公告寫「封鎖解除前禁止進入」。同事只回「知道入口在哪裡」。這能確認他理解了嗎？", "請他用自己的話說明限制仍有效時要怎麼做、由誰確認解除。若兩種語言的答案不同，先依現場程序請負責人釐清。群組裡的「收到」不能取代正式放行。"]],
    [["blog-factory-line-translation.html", "工厂交接怎么翻：工单、物料与异常确认", "交接最容易漏掉的是工作对象、未完成的数量，以及谁能解除待确认状态。先固定工单与料号，再请接班人照着来源重述剩余数量和下一步。", "工单 WO-017 写「待点收 12 件」，接班人只在 B-02 数到 11 件。能把差额写成「遗失 1 件」吗？", "先保留两个数字。「WO-017，批号 L-03，单上 12 件，B-02 实点 11 件，差 1 件，请班长复核。」复核前保留待点收状态。数量不同能确认，原因还不能确认。"], ["blog-construction-line-translation.html", "工地多语交办：作业面、变更通知与到场确认", "多工班最常在楼层、进场口和改期通知上读到不同版本。把作业面写到可以在图面定位，给每次变更可辨认的版本，并请各工班领班回报自己会在哪里、何时到场。", "领班回复「收到 v2，10:00 西入口」。时间对了，还缺哪一步？", "请他对照 v2 复述一次完整地点。「B 栋二楼东侧 E-02，10:00 在东入口集合。西入口是旧版。」把正确集合点放在前面，再指出作废项目。集合通知不代表获准开工。"], ["blog-caregiver-line-translation.html", "家庭看护交接：日常安排、回报与隐私", "家庭群组适合安排采买、探访与日常交接。先和照顾者约定谁接手、什么时候回复，以及哪些事要直接找家属或专业人员，避免重要内容淹没在聊天里。", "交班时，家属只问「毛巾补了吗？」早班已洗好 4 条，只有 2 条晾干。群里该怎么回？", "「干毛巾 2 条已放进白柜，另 2 条还在晾。晚班收干后请回复放回几条。」家属需要的是现在能拿到的数量，不必附房间照片或被照顾者的资料。"], ["blog-restaurant-foreign-worker-translation.html", "餐饮多语交接：缺料、出餐与过敏原分流", "餐饮尖峰的消息要能对回订单和菜品。班前同步停售，尖峰回复订单状态，关班交代未结事项。遇到过敏原询问，直接交给门店有权核对正式资料的人员。", "南瓜汤暂停接单后，后厨只回「T-108 可以出」。另一张 T-112 该怎么记？", "「T-108 已由后厨确认可出。T-112 仍待确认，前厅先不承诺出餐时间。新单仍暂停。」三个状态要分开记，才不会把一张旧单获准出餐当成全面恢复供应。"], ["blog-foreign-worker-safety-law.html", "外籍员工工安沟通：用多语交代风险、停止条件与理解确认", "班前先说清楚「在哪里、什么情况要停、要找谁」。请每位受影响的人重述这三点，带班者才能发现漏读、翻译偏差或不同班次收到旧版本。", "现场公告写「封锁解除前禁止进入」。同事只回「知道入口在哪里」。这能确认他理解了吗？", "请他用自己的话说明限制仍有效时要怎么做、由谁确认解除。若两种语言的答案不同，先依现场程序请负责人澄清。群里的「收到」不能取代正式放行。"]],
    [["blog-factory-line-translation.html", "How to hand over work orders, stock counts and unresolved issues", "At a shift change, three details often get lost. Which job is this? How many pieces are left? Who can clear a hold? Start with the work order and item code, then ask the incoming worker to check the original and repeat the remaining quantity and next step.", "WO-017 lists 12 units awaiting a count. The next shift finds 11 at B-02. Can they report one as lost?", "Keep both counts. “WO-017, lot L-03. Listed 12, counted 11 at B-02. Difference of 1. Please have the shift lead recount.” Leave receipt pending. The discrepancy is known, but its cause is not."], ["blog-construction-line-translation.html", "How to confirm work areas, schedule changes and arrival on site", "Crews can easily end up with different floor numbers, entrances or meeting times. Describe the work area precisely enough to locate it on the plans. Give each change a version number and ask each crew lead to repeat where and when they will arrive.", "The crew lead replies, “Got v2. West entrance at 10:00.” The time is right. What still needs checking?", "Ask the lead to read back the location from v2. “Building B, second floor, east side E-02. Meet at the east entrance at 10:00. The west entrance was in the old notice.” Put the current location first. A meeting notice does not authorize work."], ["blog-caregiver-line-translation.html", "Home care handovers, daily updates and privacy", "Use a family group to plan shopping, visits and routine handovers. Agree with the caregiver on who takes each task, when to reply and which matters go straight to family members or professionals. This keeps important details from getting lost in the chat.", "A family member asks if the towels have been restocked. The morning shift washed 4, but only 2 are dry. What goes in the group chat?", "“There are 2 dry towels in the white cabinet. The other 2 are still drying. Evening shift, please tell us how many you put away once dry.” Give the number available now. Leave out room photos and personal details."], ["blog-restaurant-foreign-worker-translation.html", "How to handle shortages, order updates and allergen questions", "During a rush, every message should identify an order and a dish. Announce unavailable items before the shift, update order status during service and hand over open issues at closing. Refer allergen questions directly to the person authorized to check the restaurant’s records.", "New pumpkin soup orders are on hold. The kitchen says only “T-108 can go out.” How should you record T-112?", "“Kitchen cleared T-108. T-112 is still pending, so do not promise a serving time. New orders remain on hold.” Keep all three statuses separate so releasing one existing order does not reopen sales."], ["blog-foreign-worker-safety-law.html", "Workplace safety across languages | Explain risks, when to stop and how to check understanding", "Before the shift, explain which area is affected, when to stop work and whom to contact. Ask everyone affected to repeat all three points. This helps the shift lead spot missed details, mistranslations and crews using an old notice.", "A notice says, “Do not enter until the restriction is lifted.” A colleague replies, “I know where the entrance is.” Does that confirm understanding?", "Ask what they will do while the restriction applies and who can confirm it has been lifted. If the two languages give different answers, ask the person in charge to clarify under site procedures. A chat acknowledgment cannot authorize entry."]],
    [["blog-factory-line-translation.html", "工場の引き継ぎを翻訳する 作業指示書、資材、異常の確認", "引き継ぎで抜けやすいのは、作業対象、残りの数量、保留を解除できる人です。作業指示書番号と品番を明記し、次の担当者に原資料を見ながら残数と次の作業を復唱してもらいましょう。", "WO-017 の検収待ちは12個。次の班が B-02 で数えると11個でした。「1個紛失」と報告してもいいでしょうか？", "両方の数を残します。「WO-017、ロット L-03。伝票12個、B-02 での実数11個、差1個。班長は再確認をお願いします」。原因が分かるまでは検収待ちのままにします。"], ["blog-construction-line-translation.html", "建設現場の多言語連絡 作業場所、変更通知、到着確認", "複数の作業班が入る現場では、階数、入場口、日程変更の情報が班ごとに食い違いがちです。図面で特定できるように場所を書き、変更のたびに版番号を付けます。各班の職長に、いつどこに来るかを返信してもらいましょう。", "班長の返信は「v2 了解。10:00に西入口」。時刻は合っています。あと何を確認しますか？", "v2 の集合場所を最後まで復唱してもらいます。「B棟2階東側 E-02、10:00に東入口に集合。西入口は旧版です」。現在の集合場所を先に伝えます。集合の連絡だけで作業を開始することはできません。"], ["blog-caregiver-line-translation.html", "在宅介護の引き継ぎ方と日々の報告、プライバシーの守り方", "家族のLINEグループは、買い物や訪問の予定を立てたり、日々の引き継ぎをしたりするのに便利です。大事な連絡が埋もれないように、誰が引き受け、いつまでに返信するか、どんなときに家族や専門職に直接連絡するかを介護者と決めておきましょう。", "家族から「タオルは補充した？」と聞かれました。早番が洗った4枚のうち、乾いたのは2枚。グループにはどう返信しますか？", "「乾いた2枚は白い棚に入れました。残り2枚は干しています。遅番の方は乾いたら収納した枚数をお知らせください」。今使える枚数を伝えます。部屋の写真や本人の個人情報は不要です。"], ["blog-restaurant-foreign-worker-translation.html", "飲食店の多言語連絡 品切れ、料理の提供、アレルゲンの問い合わせ", "混雑時でもどの注文、どの料理の話か分かるようにします。始業前に販売休止の品を共有し、混雑時は注文ごとの状況を返信し、交代時に未解決の件を引き継ぎます。アレルゲンの質問は、店の正式資料を確認する権限のある人に直接引き継いでください。", "かぼちゃスープの新規注文を停止中、厨房から「T-108 は提供可」とだけ返事が来ました。T-112 はどう記録しますか？", "「T-108 は厨房が提供可と確認済み。T-112 は確認中のため、提供時刻はまだ約束しない。新規注文は引き続き停止」。既存の1件の提供許可を販売再開と取り違えないように、三つの状態を分けて記録します。"], ["blog-foreign-worker-safety-law.html", "外国人スタッフへの安全連絡 危険と作業中止の条件を多言語で伝え、理解を確かめる", "始業前に「どこで、どんなときに止まり、誰に連絡するか」を伝え、関係者全員にこの3点を復唱してもらいます。読み落としや誤訳、他の班に旧版が届いているといった食い違いを、班長が見つけやすくなります。", "「規制解除まで立入禁止」という掲示に対し、「入口は分かります」と返事がありました。理解したと判断できますか？", "規制中はどうするか、誰が解除を確認できるかを本人の言葉で説明してもらいます。二つの言語で答えが違えば、現場の手順に従い責任者に確認します。チャットの返信は立入許可にはなりません。"]],
    [["blog-factory-line-translation.html", "공장 인수인계 번역 | 작업 지시서, 자재와 이상 상황 확인", "인수인계에서 빠지기 쉬운 정보는 작업 대상, 미완료 수량, 확인 대기 상태를 해제할 권한이 있는 사람입니다. 작업 지시서와 품목 번호를 먼저 명시하고 다음 근무자에게 원본을 보며 남은 수량과 다음 조치를 다시 말해 달라고 하세요.", "WO-017에는 검수 대기 12개로 적혀 있지만 다음 근무자가 B-02에서 센 수량은 11개입니다. 1개를 분실했다고 보고해도 될까요?", "두 수량을 모두 남기세요. “WO-017, 로트 L-03. 서류상 12개, B-02 실물 11개, 차이 1개. 반장님 재확인 부탁드립니다.” 차이의 원인은 아직 모르므로 검수 대기로 두세요."], ["blog-construction-line-translation.html", "다국어 건설 현장 업무 전달 | 작업 구역, 변경 공지와 도착 확인", "여러 작업조가 함께 일하면 층수, 출입구, 일정 변경에 관한 공지를 서로 다른 버전으로 읽기 쉽습니다. 작업 구역을 도면에서 찾을 수 있도록 적고 변경할 때마다 버전을 표시하세요. 각 조장에게 언제 어디로 갈지 직접 답해 달라고 하세요.", "반장이 “v2 확인, 10:00 서쪽 출입구”라고 답했습니다. 시간은 맞습니다. 무엇을 더 확인해야 할까요?", "v2의 장소를 빠짐없이 다시 말해 달라고 하세요. “B동 2층 동쪽 E-02, 10:00 동쪽 출입구 집합입니다. 서쪽 출입구는 이전 공지입니다.” 현재 장소부터 알리세요. 집합 공지만으로 작업을 시작할 수는 없습니다."], ["blog-caregiver-line-translation.html", "재가 돌봄 인수인계 가이드 | 일상 업무, 보고와 개인정보 보호", "가족 단체방은 장보기와 방문 일정, 일상 업무를 조율하기에 좋습니다. 중요한 내용이 대화에 묻히지 않도록 누가 맡고 언제 답할지, 어떤 경우에 가족이나 전문가에게 직접 연락할지 돌봄 제공자와 미리 정해 두세요.", "가족이 수건을 채워 뒀는지 물었습니다. 오전 근무자가 4장을 세탁했지만 2장만 말랐습니다. 단체방에 어떻게 답할까요?", "“마른 수건 2장은 흰색 수납장에 넣었습니다. 나머지 2장은 건조 중입니다. 저녁 근무자는 다 마른 뒤 몇 장을 넣었는지 알려 주세요.” 지금 쓸 수 있는 수량만 알리면 됩니다. 방 사진이나 돌봄 대상자의 개인정보는 빼세요."], ["blog-restaurant-foreign-worker-translation.html", "음식점 다국어 인수인계 | 재료 소진, 음식 제공과 알레르기 문의", "주문이 몰릴수록 어떤 주문과 메뉴에 관한 메시지인지 명확해야 합니다. 근무 전에는 판매 중단 메뉴를 공유하고 바쁠 때는 주문 상태를 알리며 마감 때는 미완료 업무를 인계하세요. 알레르기 문의는 매장의 공식 자료를 확인할 권한이 있는 담당자에게 바로 전달하세요.", "단호박 수프 신규 주문을 중단한 뒤 주방에서 “T-108은 나가도 됩니다”라고만 답했습니다. T-112는 어떻게 기록할까요?", "“주방에서 T-108 제공을 승인했습니다. T-112는 확인 중이므로 제공 시간을 약속하지 마세요. 신규 주문은 계속 중단합니다.” 기존 주문 한 건을 승인한 것을 판매 재개로 오해하지 않도록 세 상태를 구분하세요."], ["blog-foreign-worker-safety-law.html", "외국인 직원과의 산업안전 소통 | 위험과 작업 중지 조건을 여러 언어로 알리고 이해 여부 확인하기", "근무 전에 ‘어디서, 언제 멈추고, 누구에게 연락할지’를 분명히 알려 주세요. 관련자 각자가 이 세 가지를 다시 말해야 조장이 누락이나 오역, 다른 조가 이전 버전을 받은 상황을 알아차릴 수 있습니다.", "“통제가 해제될 때까지 출입 금지”라는 공지에 동료가 “입구는 알아요”라고 답했습니다. 제한을 이해했다고 볼 수 있을까요?", "통제 중에 어떻게 행동할지, 누가 해제를 확인해 줄 수 있는지 직접 설명해 달라고 하세요. 두 언어의 답이 다르면 현장 절차에 따라 담당자에게 확인하세요. 단체방 답장은 출입 허가를 대신할 수 없습니다."]],
    [["blog-factory-line-translation.html", "Cara menerjemahkan perintah kerja, jumlah barang dan masalah yang belum selesai", "Saat pergantian sif, orang sering lupa menyebut pekerjaan yang dimaksud, jumlah yang tersisa dan siapa yang boleh menyetujui pelepasan barang. Cantumkan nomor perintah kerja dan kode barang. Minta penerima tugas memeriksa dokumen asli lalu mengulangi jumlah yang tersisa dan langkah berikutnya.", "WO-017 mencatat 12 unit yang harus dicek saat diterima. Regu berikutnya hanya menghitung 11 di B-02. Bolehkah langsung melaporkan satu unit hilang?", "Catat keduanya. “WO-017, lot L-03. Tercatat 12, terhitung 11 di B-02, selisih 1. Mohon kepala regu menghitung ulang.” Tunda konfirmasi penerimaan. Penyebab selisih belum diketahui."], ["blog-construction-line-translation.html", "Pastikan area kerja, perubahan jadwal dan kedatangan setiap regu", "Setiap regu bisa menerima versi berbeda tentang lantai, pintu masuk dan jadwal baru. Tulis lokasi hingga orang lain bisa menunjukkannya di denah. Beri nomor versi untuk setiap perubahan. Minta setiap kepala regu mengulangi tempat dan waktu kedatangan.", "Kepala regu menjawab, “Sudah baca v2. Pintu barat pukul 10:00.” Waktunya benar. Apa lagi yang perlu diperiksa?", "Minta ia mengulang lokasi lengkap dari v2. “Gedung B, lantai dua sisi timur E-02. Kumpul di pintu timur pukul 10:00. Pintu barat ada di pengumuman lama.” Dahulukan lokasi baru. Pengumuman ini bukan izin mulai bekerja."], ["blog-caregiver-line-translation.html", "Jadwal harian, laporan tugas dan privasi dalam perawatan di rumah", "Grup keluarga berguna untuk mengatur belanja, kunjungan dan tugas harian. Sepakati dengan pendamping siapa yang menerima tugas, kapan perlu membalas dan hal apa yang harus langsung disampaikan kepada keluarga atau tenaga profesional. Dengan begitu, informasi penting tidak tenggelam di tengah obrolan.", "Keluarga bertanya apakah handuk sudah tersedia. Petugas pagi mencuci 4 handuk, tetapi baru 2 yang kering. Apa yang perlu disampaikan di grup?", "“Ada 2 handuk kering di lemari putih. Dua lainnya masih dijemur. Setelah kering, mohon petugas malam mengabari berapa yang sudah disimpan.” Sebutkan jumlah yang bisa dipakai sekarang. Tidak perlu foto kamar atau data pribadi."], ["blog-restaurant-foreign-worker-translation.html", "Cara melaporkan bahan habis, status pesanan dan pertanyaan tentang alergen", "Saat ramai, kaitkan setiap pesan dengan nomor pesanan dan hidangan. Sampaikan menu yang habis sebelum sif, laporkan status pesanan selama pelayanan dan teruskan urusan terbuka saat tutup. Untuk pertanyaan alergen, langsung hubungi petugas yang berwenang memeriksa catatan resmi restoran.", "Pesanan baru sup labu sedang dihentikan. Dapur hanya menjawab “T-108 boleh disajikan.” Bagaimana mencatat T-112?", "“Dapur sudah menyetujui T-108. T-112 masih menunggu konfirmasi, jadi jangan menjanjikan jam penyajian. Pesanan baru tetap ditunda.” Pisahkan ketiga status agar keputusan untuk satu pesanan lama tidak dianggap sebagai pembukaan pesanan baru."], ["blog-foreign-worker-safety-law.html", "Keselamatan kerja lintas bahasa | Kenali risiko, kapan harus berhenti dan cara memeriksa pemahaman", "Sebelum sif dimulai, jelaskan lokasi, kondisi yang mengharuskan pekerja berhenti dan siapa yang harus dihubungi. Minta setiap orang yang terdampak mengulangi ketiga hal itu. Kepala regu dapat menemukan rincian yang terlewat, terjemahan yang meleset atau regu yang menerima versi lama.", "Pengumuman berbunyi “Dilarang masuk sampai pembatasan dicabut.” Rekan menjawab, “Saya tahu letak pintu masuk.” Apakah ia sudah memahami larangan?", "Minta ia menjelaskan tindakan selama pembatasan berlaku dan siapa yang dapat memastikan pencabutannya. Jika jawaban dalam kedua bahasa berbeda, minta penanggung jawab memperjelas sesuai prosedur setempat. Balasan di grup bukan izin masuk."]]
  ];
  const examples = [
    [1, "請在 15:30 到 B 區清點剩下的 12 件。", "请在 15:30 到 B 区清点剩下的 12 件。", "Tolong hitung 12 barang yang tersisa di area B pukul 15.30."],
    [0, "明天早上 9 點改在東門集合。", "明天早上 9 点改在东门集合。", "明日の朝9時の集合場所は東門に変更です。"],
    [2, "今天下午請幫忙買兩包紙巾。", "今天下午请帮忙买两包纸巾。", "Please buy two packs of tissues this afternoon."],
    [3, "燕麥奶用完了，請先問客人，不要直接換。", "燕麦奶用完了，请先问客人，不要直接换。", "Đã hết sữa yến mạch. Hãy hỏi khách trước, đừng tự ý thay thế."],
    [4, "明天上午 9 點在東門集合。", "明天上午 9 点在东门集合。", "내일 오전 9시에 동문에서 모이세요."]
  ];
  const host = document.querySelector('#wyt-steps[data-wyt-step]');
  if (!host) return;
  const localIndex = ['zh-Hant','zh-Hans','en','ja','ko','id'].indexOf(document.documentElement.lang);
  const language = Math.max(0,localIndex);
  const t = copy[language];
  const tags = ['ja','id','en','vi','ko','zh-Hant','zh-Hans'];
  const routes = ['index.html','start.html','pricing.html','industries.html'];
  // Keep non-sensitive selections in the URL fragment when switching language or page.
  const keys = ['scene','lang','zh','plan','guide','opened'];
  const state = {scene:0,lang:0,zh:language===1?1:0,plan:0,guide:0,opened:0};
  const match = /^#wyt-steps-([0-3])-([0-4])-([01])-([0-2])-([0-4])-([01])$/.exec(location.hash);
  if (match) keys.forEach((key,i)=>{state[key]=Number(match[i+1]);});
  const fragment = (change={}) => '#wyt-steps-'+keys.map(k=>change[k]??state[k]).join('-');
  function syncLanguage() {
    document.querySelectorAll('.wyt-language-options a[hreflang]').forEach(a=>{a.hash=fragment();});
  }
  function make(tag,cls,...items) {
    const node=document.createElement(tag);
    if (cls) node.className='wf-'+cls;
    node.append(...items);
    return node;
  }
  const block=(cls,...parts)=>make('div',cls,...parts);
  const caption=(text)=>block('label',text);
  const line=(text,lang,style='bubble')=>{
    const node=block(style,text);
    if (lang) node.lang=lang;
    return node;
  };
  function link(label,path,accent=false) {
    const a=make('a',accent?'primary':'link',label);
    a.href=path;
    return a;
  }
  const route=(i,label=t.nav[i],change={},accent=false)=>link(label,routes[i]+fragment(change),accent);
  function chooser(key,labels,title) {
    const group=block('row');
    group.setAttribute('role','group');
    group.setAttribute('aria-label',title);
    labels.forEach((label,i)=>{
      const btn=make('button','pick',label);
      btn.type='button';
      btn.setAttribute('aria-pressed',String(state[key]===i));
      btn.dataset.choice=key+i;
      btn.addEventListener('click',()=>{
        if (state[key]===i) return;
        state[key]=i;
        if (key==='guide') state.opened=0;
        render();
        syncLanguage();
        host.querySelector('[data-choice="'+key+i+'"]').focus({preventScroll:true});
      });
      group.append(btn);
    });
    return group;
  }
  function command(text) {
    const code=line(text,'zh-Hant','code');
    const button=make('button','select',t.select);
    button.type='button';
    button.addEventListener('click',()=>{
      const selection=window.getSelection();
      if (!selection) return;
      const range=document.createRange();
      range.selectNodeContents(code);
      selection.removeAllRanges();
      selection.addRange(range);
    });
    return block('command',code,button);
  }
  function home() {
    const i=state.scene, x=examples[i], z=state.zh;
    const left=block('paper',
      make('h3','heading',t['head'+i][0],' ',make('span','green',t['head'+i][1])),
      block('copy',t.lead),
      block('row',route(1,t.try,{lang:x[0]},true),route(3,t.guide,{guide:i,opened:0})),
      route(2,t.start,{plan:0}),block('note',t.see));
    const right=block('night',caption(t.sample+'   /   '+t.areas[i]),
      caption(t.labels[0]+' · '+t.langs[5+z]),line(x[1+z],tags[5+z]),
      caption(t.labels[1]+' · '+t.langs[x[0]]),line(x[3],tags[x[0]],'greenbox'),
      caption(t.labels[2]),line(t['reply'+i]),
      block('check',make('b','',t.labels[3]),'   '+t.checks[i]));
    return [chooser('scene',t.areas.slice(0,4),t.nav[0]),split(left,right)];
  }
  function split(left,right) {
    const layout=block('split',left,right);
    layout.setAttribute('aria-live','polite');
    return layout;
  }
  function setup() {
    const {lang,zh}=state, x=examples.find(a=>a[0]===lang);
    const names=copy[0].langs;
    return [split(block('paper',
      caption('01   '+t.which[0]),chooser('lang',t.langs.slice(0,5),t.which[0]),
      caption('02   '+t.which[1]),chooser('zh',t.langs.slice(5),t.which[1]),
      block('copy',t.plain),command('@語言設定 '+names[lang]+' '+names[zh+5]),block('note',t.warn)),
      block('night',caption(t.sample),
        make('h3','heading',t.langs[lang]+' ↔ '+t.langs[5+zh]),
        line(x[3],tags[lang]),line(x[1+zh],tags[5+zh],'greenbox'),
        block('copy',t.verify),block('note',t.see))),
      block('quota',make('b','',t.free),'   '+t.quota),
      block('row',route(0),route(2,t.nav[2],{},true))];
  }
  function plan() {
    const i=state.plan;
    const steps=make('ol','list',...t['s'+i].map(s=>make('li','',s)));
    const actions=block('row',route(1));
    if (!i) actions.append(link(t.start,'join.html',true));
    else actions.append(route(3));
    return [chooser('plan',t.states,t.nav[2]),
      split(block('paper',steps,actions),
        block('night',caption(i===0?t.id:t.cmd),
          i===0?line('@wanyutongtw','en','code'):command(i===1?'@方案':'@群組狀態'),
          block('copy',i===0?t.quota:t.confirm)))];
  }
  function guide() {
    const i=state.guide, [path,title,text,question,answer]=articles[language][i];
    const details=make('details','solution',make('summary','',t.answer),block('copy',answer));
    details.open=!!state.opened;
    details.addEventListener('toggle',()=>{
      if (!details.isConnected) return;
      state.opened=Number(details.open);
      syncLanguage();
    });
    return [chooser('guide',t.areas,t.nav[3]),
      split(block('paper',make('h3','heading',title),block('copy',text),link(t.read,path,true)),
        block('night',caption(t.practice+'   /   0'+(i+1)),block('question',question),details)),
      block('row',route(0,t.nav[0],i<4?{scene:i}:{}),route(1,i<4?t.try:t.nav[1],i<4?{lang:examples[i][0]}:{}))];
  }
  const pages={home:[0,t.work,home],setup:[1,t.pick,setup],plan:[2,t.plan,plan],guide:[3,t.reads,guide]};
  const [position,title,section]=pages[host.dataset.wytStep];
  function render() {
    const heading=make('h2','title',title);
    heading.id='wyt-steps-title';
    host.replaceChildren(block('eyebrow',t.nav[position]),heading,...section());
    host.hidden=false;
  }
  host.setAttribute('role','region');
  host.setAttribute('aria-labelledby','wyt-steps-title');
  render();
  if (match) {
    syncLanguage();
    requestAnimationFrame(()=>host.scrollIntoView({block:'start'}));
  }
  if (position===2) {
    document.querySelectorAll('#pricing .btn-plan[data-btn="contact"]').forEach(a=>{
      a.setAttribute('href',fragment({plan:1}));
      a.addEventListener('click',e=>{
        if (e.ctrlKey||e.altKey||e.metaKey||e.shiftKey||e.button!==0) return;
        e.preventDefault();
        state.plan=1;
        render();
        syncLanguage();
        host.querySelector('[data-choice="plan1"]').focus({preventScroll:true});
        host.scrollIntoView({block:'start'});
      });
    });
  }
})();
