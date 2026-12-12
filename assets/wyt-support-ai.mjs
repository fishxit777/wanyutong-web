import { TOPIC_IDS } from "./wyt-support-content.mjs";

const REVIEWED_WORKER_URL = 'https://wanyutong-support-ai.11stars.workers.dev/v1/chat';
const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]']);
const SENSITIVE = /(?:\b(?:https?:\/\/|www\.)|[\p{L}\p{N}.+_-]+@[\p{L}\p{N}.-]+\.[\p{L}]{2,}|@[\p{Script=Latin}\d_]{2,}|(?:\d[\s+()\-./－()（）]*){6,}|\b[\da-z]{3,}(?:-[\da-z]{2,}){2,}\b|\b(?=[a-z0-9]*\d)[a-z0-9]{10,}\b|訂單(?:號碼|編號)|订单(?:号码|编号)|交易編號|交易编号|手機號碼|手机号码|身分證|身份证|驗證碼|验证码|住址|地址是|電子郵件是|电子邮件是|信箱是|密碼|密码|\b(?:password|passcode|otp|credit card|email address|phone number|home address|order (?:number|id)|transaction (?:number|id)|nomor (?:pesanan|transaksi|telepon)|alamat (?:rumah|email)|kata sandi)\b|注文番号|電話番号|パスワード|認証コード|주문 번호|전화번호|비밀번호|인증 코드)/iu;
const PERSONAL_CASE = /(?:訂單|订单|交易|付款證明|付款证明|收據|收据|發票|发票|我叫|我的姓名|我的名字|聯絡地址|联系地址|\b(?:invoice|receipt|name is|my name|pesanan|transaksi|nama saya|bukti bayar)\b|支払い明細|領収書|氏名|名前は|거래 내역|영수증|이름은)/iu;
const SAFE_LEAD = /^[\p{L}\p{M}\s。、，．！？「」『』,.'’!?¿¡-]+$/u;

export const AI_COPY = {
  "zh-Hant": {
    lead: "AI 可接著回答公開 FAQ。請勿輸入訂單、帳密或其他個人資料。",
    usage: "群組用量可以回原本的 LINE 群組傳送 @群組狀態；私訊用量在個人對話的「用量與到期」查看。",
    signal: /萬語通|翻譯|語言|越南文|印尼文|日文|韓文|群組|機器人|額度|次數|幾則|語音|圖片|照片|摘要|報表|隱私|到期|方案|收費|費用|退款|付款|升級|使用上限|用量/u,
    followup: /^(?:(?:那|所以|對了|請問|如果)?[，、\s]*)?(?:還?剩(?:多少(?:則|次)?|幾(?:則|次))(?:(?:要\s*)?(?:去|在)?哪(?:裡)?(?:看|查))?|還?有多少(?:則|次)?|這要(?:在哪(?:裡)?|怎麼)(?:看|查)|要(?:在哪(?:裡)?|怎麼)(?:看|查)|剩下的呢|在哪(?:裡)?(?:看|查))[？?。！!]*$/u,
    usageQuestion: /(?:(?:怎麼|如何|在哪(?:裡)?|哪(?:裡)?)\s*(?:看|查)|(?:剩多少|剩幾(?:則|次)|剩餘用量|用量多少).{0,8}(?:看|查)|查.{0,8}(?:剩多少|剩幾(?:則|次)|剩餘用量))/u,
  },
  "zh-Hans": {
    lead: "AI 可以继续回答公开常见问题。请勿输入订单、账号密码或其他个人信息。",
    usage: "查询群组用量时，在原来的 LINE 群组发送 @群組狀態；个人私信的用量可以在「用量與到期」中查看。",
    signal: /万语通|翻译|语言|越南语|印尼语|日语|韩语|群组|群聊|机器人|额度|次数|几条|语音|图片|照片|摘要|报表|隐私|到期|方案|收费|费用|退款|付款|升级|使用上限|用量/u,
    followup: /^(?:(?:那|所以|对了|请问|如果)?[，、\s]*)?(?:还?剩(?:多少(?:条|次)?|几(?:条|次))(?:(?:要\s*)?(?:去|在)?哪(?:里)?(?:看|查))?|还?有多少(?:条|次)?|这要(?:在哪(?:里)?|怎么)(?:看|查)|要(?:在哪(?:里)?|怎么)(?:看|查)|剩下的呢|在哪(?:里)?(?:看|查))[？?。！!]*$/u,
    usageQuestion: /(?:(?:怎么|如何|在哪(?:里)?|哪(?:里)?)\s*(?:看|查)|(?:剩多少|剩几(?:条|次)|剩余用量|用量多少).{0,8}(?:看|查)|查.{0,8}(?:剩多少|剩几(?:条|次)|剩余用量))/u,
  },
  en: {
    lead: "Ask AI a follow-up about the public FAQ. Leave out order details and personal information.",
    usage: "To check group usage, send @群組狀態 in the original LINE group. For personal usage, open “用量與到期” (Usage & Expiry) in your private chat.",
    signal: /\b(?:wanyutong|translat(?:e|ion|ing)|languages?|indonesian|vietnamese|korean|japanese|groups?|bot|allowance|quota|limits?|daily|plans?|pricing|prices?|upgrad(?:e|ing)|payments?|refunds?|renew|usage|report|privacy|voice|images?|photos?|summar(?:y|ies)|ocr)\b/iu,
    followup: /^(?:(?:and|so|then)\s+)?(?:how (?:many|much) (?:are |is |do i have )?left|(?:where|how) (?:can|do|should) i (?:see|check|find|look up)(?: (?:it|that|what(?:'s| is) left|how many (?:are|i have) left))?|what about (?:the )?rest)[?.!]*$/iu,
    usageQuestion: /\b(?:where|how)\b.{0,48}\b(?:check|see|find|look up)\b|\b(?:check|see)\b.{0,30}\b(?:remaining|left|allowance|quota|usage)\b/iu,
  },
  ja: {
    lead: "公開 FAQ について AI に続けて質問できます。注文情報や個人情報は入力しないでください。",
    usage: "グループの利用枠は元の LINE グループで @群組狀態 と送信して確認できます。個人の利用状況は個人チャットの「用量與到期」を開いてください。",
    signal: /万語通|翻訳|言語|インドネシア語|ベトナム語|グループ|ボット|制限|無料枠|利用枠|残り回数|ボイス|音声|画像|写真|要約|レポート|プライバシー|プラン|料金|支払い|返金|アップグレード|更新|利用状況/u,
    followup: /^(?:では|じゃあ|それなら)?[、\s]*(?:残りは(?:何回|いくつ|どこで確認)(?:できますか|ですか)?|(?:どこ|どうやって)で?確認できますか|(?:どこ|どうやって)で?見られますか)[？?。！!]*$/u,
    usageQuestion: /(?:どこ|どうやって|方法).{0,24}(?:見る|見られ|確認|調べ)|(?:確認|調べる)方法/u,
  },
  ko: {
    lead: "공개 FAQ에 관해 AI에게 이어서 물어보세요. 주문 정보와 개인정보는 입력하지 마세요.",
    usage: "단체 대화방 사용량은 원래의 LINE 단체 대화방에서 @群組狀態 를 보내 확인하세요. 개인 사용량은 개인 채팅의 「用量與到期」에서 확인할 수 있어요.",
    signal: /번역|언어|인도네시아어|베트남어|그룹|단체|봇|한도|횟수|남은.{0,8}(?:건|회)|음성|이미지|사진|요약|보고서|개인정보|요금|결제|환불|갱신|사용량/u,
    followup: /^(?:그럼|그러면)?\s*(?:얼마나 남았나요|몇 (?:건|회) 남았나요|남은 (?:건|횟수|양)는 어디서 확인하나요|어디서 (?:보나요|확인하나요)|어떻게 확인하나요)[?？.!]*$/u,
    usageQuestion: /(?:어디|어떻게).{0,26}(?:확인|보나요|볼 수)|(?:확인|조회)\s*방법/u,
  },
  id: {
    lead: "Ajukan pertanyaan lanjutan ke AI seputar FAQ publik. Jangan masukkan data pesanan atau data pribadi.",
    usage: "Untuk kuota grup, kirim @群組狀態 di grup LINE asal. Untuk kuota pribadi, buka “用量與到期” di chat pribadi.",
    signal: /\b(?:wanyutong|terjemah\w*|bahasa|indonesia|vietnam|korea|jepang|grup|bot|kuota|batas|gratis|paket|biaya|harga|bayar\w*|pembayaran|refund|dana|perpanjang|privasi|suara|gambar|foto|ringkasan|laporan|penggunaan)\b/iu,
    followup: /^(?:(?:kalau begitu|jadi|terus|lalu|dan)[,\s]+)?(?:sisa(?:nya)? berapa|berapa (?:sisa|yang tersisa)|(?:cek|lihat) di mana|di mana (?:bisa )?(?:cek|lihat)|bagaimana cara (?:cek|melihat)(?:nya)?)[?.!]*$/iu,
    usageQuestion: /\b(?:di mana|bagaimana|cara)\b.{0,26}\b(?:cek|periksa|lihat|melihat)\b|\b(?:cek|lihat)\b.{0,10}\bdi mana\b/iu,
  },
};

export function getSupportAiEndpoint(value, previewOrigin) {
  if (!value) return "";
  try {
    const url = new URL(value);
    if (url.href === REVIEWED_WORKER_URL) return REVIEWED_WORKER_URL;
    if (!previewOrigin || !LOOPBACK.has(url.hostname) || !/^https?:$/u.test(url.protocol)) return "";
    const preview = new URL("/local-support-ai", previewOrigin);
    return url.href === preview.href ? preview.href : "";
  } catch {
    return "";
  }
}

export function isPublicAiQuestion(question, locale, previousTopic) {
  if (!Object.hasOwn(AI_COPY, locale) || typeof question !== "string" || question.length > 240) return false;
  const copy = AI_COPY[locale];
  const normalized = question.normalize("NFKC").trim();
  if (!normalized || normalized.length > 240 || SENSITIVE.test(normalized) || PERSONAL_CASE.test(normalized)) return false;
  return copy.signal.test(normalized) || (TOPIC_IDS.includes(previousTopic) && copy.followup.test(normalized));
}

export function isUsageFollowup(question, locale, previousTopic) {
  if (previousTopic !== 4 || !isPublicAiQuestion(question, locale, previousTopic)) return false;
  return AI_COPY[locale].usageQuestion.test(question.normalize("NFKC"));
}

export async function requestSupportAi(endpoint, { locale, question, previousTopic }, signal) {
  const destination = getSupportAiEndpoint(endpoint, globalThis.location?.origin);
  if (!destination || signal?.aborted || !isPublicAiQuestion(question, locale, previousTopic)) return null;
  const controller = new AbortController();
  const abort = () => controller.abort();
  const timeout = setTimeout(abort, 4000);
  signal?.addEventListener("abort", abort, { once: true });
  try {
    const response = await fetch(destination, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        locale,
        question: question.normalize("NFKC").trim(),
        previousTopic: TOPIC_IDS.includes(previousTopic) ? previousTopic : null,
      }),
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
      signal: controller.signal,
    });
    if (!response.ok) return null;
    const data = await response.json();
    if (!TOPIC_IDS.includes(data?.topic)) return null;
    const lead = typeof data.lead === "string" ? data.lead.trim() : "";
    return {
      id: data.topic,
      lead: lead.length <= 80 && SAFE_LEAD.test(lead) ? lead : "",
      focus: data.topic === 4 && data.focus === "usage_status" ? "usage_status" : null,
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
    signal?.removeEventListener("abort", abort);
  }
}
