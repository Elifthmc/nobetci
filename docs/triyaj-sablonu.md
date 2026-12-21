# Alarm Triyaj Notu (Şablon)

> Her alarm için bu şablonu doldur. Önce kendin yorumla, sonucu sonra kontrol et.
> Bu altı başlık, bir SOC analistinin kafasındaki sıralamanın yazıya dökülmüş hâlidir
> ve NÖBETÇİ'nin üreteceği çıktının da iskeletidir.

---

## Kimlik
- **Alarm / Kural ID:**
- **Tarih – Saat:**
- **Kaynak makine (ajan):**
- **Analist:**

## 1. Ne oldu? (Gözlem — sadece gerçekler, yorum yok)
Ham alarmda ne görüyorum? Yorum katmadan, sadece log alanlarından okuduğumu yaz:
- Hangi kullanıcı?
- Hangi süreç / program? Hangi komut satırı?
- Onu başlatan süreç (parent) ne?
- Hangi IP / hedef?

## 2. ATT&CK eşlemesi
- **Taktik** (saldırganın amacı — NEDEN):
- **Teknik** (nasıl yaptı — NASIL): `T####`
- attack.mitre.org'da bu tekniği okudum. Tek cümle özet:
- Bu teknik hangi gerçek saldırılarda / gruplarda kullanılıyor:

## 3. Gerçek mi, yanlış pozitif mi?
Bu davranış bu makinede beklenen / normal bir şey mi? Kanıtım ne?
- [ ] Gerçek pozitif (True Positive)
- [ ] Yanlış pozitif (False Positive)
- [ ] Belirsiz — daha fazla inceleme gerek
- **Gerekçe:**

## 4. Ne kadar ciddi? (Önem)
Üç soruyla düşün:
- Etkilenen varlık ne kadar kritik? (sıradan kullanıcı mı, sunucu / yönetici mi?)
- Teknik ne sağlıyor? (sadece bilgi toplama mı, yoksa tam erişim / kalıcılık mı?)
- Saldırı zincirinin neresindeyiz? (ilk temas mı, yoksa veri sızdırmaya mı yakın?)
- **Önem:** Düşük / Orta / Yüksek / Kritik —  **Gerekçe:**

## 5. Sıradaki 3 adım
1.
2.
3.

## 6. Karar
**Yükselt (escalate) / İzlemeye al / Kapat** — tek cümle gerekçe:

---

### Doldururken kendine sor
- 1. başlıkta yorum yaptıysam durup sadece gerçeği yazdım mı?
- Risk tahminimi hangi somut kanıta dayandırdım?
- Yanlış pozitif dediysem, "neden normal" sorusuna net cevabım var mı?
- Bir teknik mülakatta "bunu neden Yüksek işaretledin?" sorusuna bu notla cevap verebilir miyim?
