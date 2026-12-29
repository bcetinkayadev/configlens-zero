<div align="center">
  <img src="web/brand.svg" width="72" alt="">
  <h1>BTester</h1>
  <p>Windows güvenlik ayarları için 80 yerel kontrol · 8 kategori · Türkçe rapor</p>
  <p><strong><a href="https://bcetinkayadev.github.io/configlens-zero/#baslat">Canlı demoyu başlat</a></strong> &nbsp; · &nbsp; <strong><a href="https://github.com/bcetinkayadev/configlens-zero/raw/refs/heads/main/downloads/BTester-Windows-x64.zip">Windows x64 için indir</a></strong> &nbsp; · &nbsp; <a href="downloads/SHA256SUMS.txt">SHA-256</a> &nbsp; · &nbsp; <a href="LICENSE">MIT lisansı</a></p>
</div>

**Demoyu dene.** Bağlantıya tıkladığında tarayıcıda kurgusal bir Windows 11 raporu açılır. **Yüksek** kutusunu seç, bir bulguya tıklayıp öneriyi oku. **Örnek değişimi gör** ile iki örnek raporda durumu değişen kontrolleri karşılaştır. Demo bilgisayarına erişmez.

**Kendi bilgisayarını denetle.** BTester yalnızca çalıştığı bilgisayardaki ayarları okur. Güvenlik ilkelerini değiştirmez ve raporunu bir sunucuya göndermez.

> **1.0.0-rc.1** imzasız bir ön sürümdür. Windows x64 ve .NET Framework 4.8 için derlendi. Gerçek bir Windows bilgisayarındaki denetim akışı henüz doğrulanmadı. Önce kurumunun onayladığı bir test cihazında dene. Güvenlik uyarıları alırsan BT ekibine danış.

## İlk raporun

1. Windows paketini indir. ZIP dosyasının bulunduğu klasörde PowerShell ile `Get-FileHash .\BTester-Windows-x64.zip -Algorithm SHA256` çalıştır. Değeri [yayımlanan ilk satırla](downloads/SHA256SUMS.txt) karşılaştır. Eşleşmiyorsa dosyayı çalıştırma. Bu kontrol dosyanın bütünlüğünü sınar. Yayıncı imzası sağlamaz.
2. ZIP dosyasını çıkar. Yalnızca yönetmeye yetkili olduğun cihazda `BTester.exe` dosyasını aç. Windows, bilgisayar ilkeleri ve güvenlik günlükleri gibi kısıtlı veriler için yönetici onayı ister.
3. **Denetimi başlat** düğmesine tıkla. Tamamlandığında **Raporu aç** veya **Klasörü aç** seçeneğini kullan.

Her çalıştırma, işlemi çalıştıran hesabın `%LOCALAPPDATA%\BTester\Reports` dizininde ayrı bir klasör oluşturur.

| Çıktı | İçerik ve kullanım |
| --- | --- |
| `Rapor.html` | Gözlemler ve öneriler. Güncel bir tarayıcıda çevrimdışı açılır. **PDF / Yazdır** seçeneği filtrelerden bağımsız olarak tüm kontrolleri içerir. |
| `Ozet.json` | Biçim sürümü, kontrol kimlikleri ve durumlar. Raporda **Önceki özeti seç** ile aynı cihazın önceki sonucunu karşılaştır. |

Web demosundaki **Özet aç** düğmesi de aynı JSON biçimini tarayıcıda işleyebilir. Dosya seçildiğinde içeriği sunucuya gönderilmez. Karşılaştırma yalnızca durum değişikliğini gösterir. Özetlerde cihaz kimliği bulunmadığından iki dosyanın aynı cihaza ait olduğunu sen doğrulamalısın.

## Hangi ayarlara bakar?

| Kategori | Kontrol | Örnekler |
| --- | ---: | --- |
| Windows ve güncellemeler | 8 | Güncelleme tarihleri, yeniden başlatma, WSUS |
| Cihaz koruması | 7 | Secure Boot, TPM, BitLocker, bellek bütünlüğü |
| Uç nokta koruması | 12 | Defender çalışma modu, koruma durumu, imza yaşı |
| Güvenlik duvarı | 7 | Üç profil, varsayılan gelen trafik, RDP ve SMB kural kapsamı |
| Hesap ve oturum | 14 | Yerel yöneticiler, disk bakım hakkı, hesap kilitleme |
| Uzaktan erişim | 9 | RDP, kullanıcı onayı, NLA, oturum hakları |
| Ağ protokolleri | 10 | SMB imzalama, eski TLS ilke değerleri, LLMNR |
| İlkeler ve kayıtlar | 13 | Grup İlkesi sürüm farkları, LAPS ve güvenlik olayları |
| **Toplam** | **80** | [Tüm kontroller ve öneriler](web/catalog.json) |

## Sonuçları yorumlama

- **Yüksek** sonuçları önce doğrula. Örneğin geniş bir gruba disk bakım hakkı tanımlanmışsa grup üyelerini, ilgili cihazı ve görev ihtiyacını incele. Bu bulgu tek başına yetki yükseltilebildiğini kanıtlamaz.
- **İncele** sonuçlarını şirket politikanla karşılaştır. Başka bir antivirüs ürünü kullanılıyorsa Defender pasif olabilir.
- **Belirsiz** sonuçlarda izin, sağlayıcı veya veri eksik olabilir. Bunlar uygun sayılmaz.
- **Uygun** yalnızca ilgili ölçütün karşılandığını belirtir. **Bilgi** bağlam sağlar.

Bu araç tüm güvenlik açıklarını bulamaz. CVE eşleştirmesi, ağ taraması, uzaktan erişim denemesi ve otomatik düzeltme yapmaz. GPO incelemesi bilgisayar kapsamındaki yerel sonuçlara, tanınan Türkçe ve İngilizce kalıplara dayanır. Grup denetimleri doğrudan üyelikleri ve yaygın grup adlarını inceler. Etkin izin hesabı yapmaz. Güvenlik duvarı özetleri açıkça tanımlanmış TCP/UDP portlarını ve belirli genel kaynak adreslerini kapsar. Bir izin kuralı dışarıdan erişimin mümkün olduğunu göstermez.

## Veri güvenliği

HTML raporu ve durum özeti kurum içi yapılandırmayı açığa çıkarabilir. Bunları GitHub'a veya hata bildirimlerine ekleme. BTester bilgisayar ilkeleri için Windows'un `gpresult` ve `secedit` araçlarını kullanır. Geçici çıktılar olağan bitişte silinir. İşlem zorla sonlandırılırsa `%LOCALAPPDATA%\BTester\temp` altında dosya kalabilir. Windows, hesap adlarını çözümlerken kendi etki alanı hizmetlerine başvurabilir.

## Kaynaktan derleme

Windows üzerinde .NET Framework 4.8 Developer Pack ile Visual Studio Build Tools kurulu bir Developer PowerShell penceresinde depo kökünden çalıştır.

```powershell
msbuild .\src\BTester.csproj /t:Rebuild /p:Configuration=Release
```

Çıktı `src\bin\Release\BTester.exe` olur. `tools\package.ps1` sürümü yeniden derler ve `downloads` altındaki ZIP ile sağlama toplamlarını yeniler. Derleme ve paketleme adımlarında yönetici yetkisi gerekmez.

Web uygulaması harici JavaScript paketi gerektirmez. Node.js 22 veya üzeriyle proje kökünde çalıştır.

```sh
npm run typecheck:core
npm test
npm run build
```

`dist/index.html` ile yerel önizlemeyi aç. GitHub Actions, web testlerini çalıştırır ve `dist` içeriğini GitHub Pages üzerinde yayımlar. Bu işlem Windows cihazının denetimini çalıştırmaz.

[Windows denetim kodu](src/Engine.cs) · [Masaüstü arayüzü](src/Desktop.cs) · [Rapor görüntüleyici](web/app.js) · [Test planı](docs/TEST.md)
