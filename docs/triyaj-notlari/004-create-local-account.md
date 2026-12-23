# Triyaj Notu #004 — New user account created (T1136.001)

## Kimlik
- **Event:** Windows **4720** (A user account was created)
- **Tarih – Saat:** 2026-12-22 ~15:49 (yerel)
- **Kaynak makine:** DESKTOP-S3KU8QP (ajan 001)
- **Analist:** Elif
- **Kaynak:** Atomic Red Team T1136.001 Test 4 (lab)
- **Wazuh seviyesi:** low

## 1. Ne oldu? (sadece gerçekler)
- `elift` kullanıcısı, `T1136.001_CMD` adında yeni bir yerel hesap oluşturdu.
- Subject (yapan): elift · Target (oluşturulan): T1136.001_CMD
- PrimaryGroupId 513 → standart kullanıcı (yönetici değil).
- UAC: önce devre dışı + parolasız oluşturuldu; korelasyon alarmları (enabled,
  password reset, added to group Users) hesabın etkinleştirilip kullanıma hazırlandığını gösteriyor.
- 4720 komut satırını göstermez (lsass yazar); `net user /add` komutunu görmek için
  aynı andaki Sysmon net.exe olayı korele edilmeli.

## 2. ATT&CK eşlemesi
- Teknik: **T1136.001 (Create Account: Local Account)**, taktik **Persistence (Kalıcılık)**.
- Saldırgan neden yapar: Asıl giriş yolu kapansa bile geri dönebilmek için arka kapı hesabı.

## 3. Korelasyon (önemli)
Tek eylem (hesap oluşturma) ~5 ilişkili alarm üretti: created + enabled + password reset
+ added to group + modified. Bunlar 5 vaka değil, **tek bir olay**. Analist bunları gruplar.

## 4. Gerçek mi, yanlış pozitif mi?
- Tespit **doğru** (gerçek hesap oluşturma).
- Lab gerçeği: Atomic test → zararsız kök neden.
- **Gerçek ortamda:** habersiz yerel hesap oluşturma = güçlü ele geçirilme işareti.
  Normal kullanıcı kendi makinesinde hesap açmaz; ya BT (değişiklik kaydıyla) ya saldırgan.
- Etiket: GERÇEK POZİTİF; lab'da zararsız, üretimde ciddi.

## 5. Ne kadar ciddi? (seviye ≠ öncelik — eksik değerlendirme örneği)
- **Wazuh seviyesi: LOW.** Ama kalıcılık tekniği ve habersiz hesap = yüksek öncelik olmalı.
- Standart hesap (admin değil) → biraz daha az ciddi; admin olsaydı KRİTİK.
- Gerçek SOC önceliği: **ORTA-YÜKSEK** (değişiklik kaydı yoksa). Wazuh bunu eksik değerlendiriyor.
- #003 ile çift ders: seviyeye ne yukarı ne aşağı yönde güvenilir; bağlam belirler.

## 6. Sıradaki 3 adım
1. Sysmon net.exe olayını korele et → komut satırı + parent process (kim/ne oluşturdu).
2. Değişiklik kaydı / bilinen BT işlemi var mı, doğrula (üretimde).
3. Hesap ayrıcalıklı gruba eklendi mi, giriş yaptı mı (4624) kontrol et.

## 7. Karar
- **Lab:** doğrulanmış zararsız → cleanup ile sil.
- **Üretim:** değişiklik kaydı yoksa **yükselt/soruştur** — kalıcılık şüphesi.

---
*NÖBETÇİ veri seti kaydı #004. Dersler: kalıcılık > keşif; korelasyon; Wazuh eksik değerlendirebilir.*
