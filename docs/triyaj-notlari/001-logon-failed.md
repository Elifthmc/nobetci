# Triyaj Notu #001 — Logon failed (sahtekullanici)

## Kimlik
- **Kural ID / Event:** 3d0ef19c-… / Windows Event **4625**
- **Tarih – Saat:** 2026-12-21 ~14:49 (yerel)
- **Kaynak makine:** DESKTOP-S3KU8QP (ajan 001)
- **Analist:** Elif

## 1. Ne oldu? (sadece gerçekler)
DESKTOP-S3KU8QP üzerinde, **`elift`** oturumundan, var olmayan **`sahtekullanici`**
hesabına kısa sürede **6 başarısız oturum açma** denemesi (Event 4625).
- Kaynak IP: **::1** (localhost — makinenin kendisi)
- LogonType: **2** (etkileşimli)
- Status: 0xc000006d / SubStatus: **0xc0000064** = "kullanıcı adı yok"
- Başlatan süreç: svchost.exe

## 2. ATT&CK eşlemesi
- **Kuralın etiketi (geniş):** T1110 (Brute Force) + T1078 (Valid Accounts), 5 taktik.
- **Gerçekte olan (daraltılmış):** Taktik = **Credential Access**, Teknik = **T1110 Brute Force**.
- T1078'i (Valid Accounts) **eledim**: geçerli bir hesap kullanılmadı ve başarı yok.
  → Ders: Kural çoğu olasılığı etiketler; analist, olaya gerçekten uyanı seçer.

## 3. Gerçek mi, yanlış pozitif mi?
- Tespit **doğru** (gerçek bir başarısız giriş kalıbı var).
- **SubStatus 0xc0000064** → hedef hesap sistemde yok. Sıradan bir kullanıcı kendi şifresini
  yanlış girse kendi (var olan) hesabına denerdi; var olmayan bir hesaba art arda denemek
  otomatik bir aracı düşündürür.
- **IpAddress ::1** → yerel; uzaktan saldırı değil. (Önemli triyaj sinyali.)
- **4624 yok** → hiçbir deneme tutmadı.
- **Laboratuvar gerçeği:** Bunu ben ürettim → zararsız kök neden.
- **Etiket:** GERÇEK POZİTİF (tespit doğru) / kök neden zararsız (lab).

## 4. Ne kadar ciddi?
- Varlık: sıradan iş istasyonu.
- Teknik ne sağlıyor: sadece deneme, erişim yok.
- Zincirin neresi: ilk temas, ilerleme yok.
- Yerel kaynak + başarı yok + tek makine → **DÜŞÜK**.
- (Uzak bir IP'den yüzlerce deneme veya ardından bir 4624 gelseydi → Yüksek/Kritik olurdu.)
- Wazuh da "low" dedi; bu alarmda seviye ile yorumum örtüşüyor.

## 5. Sıradaki 3 adım
1. Aynı zaman penceresinde aynı kaynaktan **4624 (başarılı giriş)** var mı, doğrula.
2. `elift` oturumunda bu denemeyi hangi süreç başlattı, incele.
3. Aynı hedef hesap başka makinelerde de deneniyor mu, kontrol et.

## 6. Karar
**İzle / Kapat** — yerel, başarısız ve tek seferlik; zincirleme (lateral/başarı) kanıtı yok.

---
*Bu not NÖBETÇİ'nin veri setinin 001 numaralı kaydıdır. Ham alarm: data/ (commit edilmez).*
