# Windows sürümü için doğrulama planı

Bu işlemleri yalnızca yetkili, yalıtılmış bir Windows x64 test ortamında yap. Test için mevcut güvenlik ayarlarını kapatma. Denetim sonuçlarını veya makine bilgilerini açık hata kaydına ekleme.

1. ZIP ve içinden çıkan uygulama için SHA-256 değerlerini kontrol et. Uygulamanın imzasız ön sürüm olarak işaretlendiğini doğrula.
2. Windows yönetici onayını reddet. Uygulama açılmamalı ve rapor oluşmamalı.
3. Uygulamayı yeniden açıp onay ver. Başlatmadan önce yeni rapor oluşmadığını kontrol et. Denetimi başlat. Sekiz aşamanın sonunda iki çıktı beklenir.
4. Özet JSON içindeki 80 benzersiz kimliği katalogla karşılaştır. Bir sağlayıcı yoksa ilgili alanın belirsiz olduğunu kontrol et. Herhangi bir hesap adı, IP adresi veya olay içeriği özet dosyasında yer almamalı.
5. Gerekli izinlerle Windows Güvenliği ve Güvenlik Duvarı ekranlarında görülen durumu rapordaki profil ve koruma bilgileriyle karşılaştır. Test ortamında etki alanı varsa bilgisayar ilkesini yetkili yönetim konsolu ile kontrol et.
6. Klasörü aç. Geçici dışa aktarma klasörünün temizlendiğini ve önceki raporların korunduğunu doğrula. Raporu çevrimdışı aç, Türkçe arama yap ve PDF baskı önizlemesinde önerileri denetle.
7. Aynı özeti kendisiyle karşılaştır. Değişen kontrol sayısı sıfır olmalı. Geçersiz bir JSON dosyasını seçtiğinde eski rapor ekranda kalmalı.
8. Farklı ölçeklerde metin kesilmesini, klavye erişimini ve yönetici hesabı değiştiğinde raporun hangi kullanıcı profiline yazıldığını kontrol et.

## Örnek verilerle otomatik kontroller

Depo kökünde 64 bit Windows PowerShell 5.1 ile kaynak kodu derledikten sonra `.\tests\PolicyTests.ps1` çalıştır. Bu betik cihazı denetlemeden, derlenen programın içindeki sınıflara kurgusal ilke girdileri verir. Kontrol kataloğunu, grup atamalarını, eksik alanları, GPO hata ve sürüm kalıplarını, özetin veri sınırını ve HTML metin kodlamasını doğrular.
