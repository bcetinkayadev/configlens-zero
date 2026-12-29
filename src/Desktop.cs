using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;
using System.Reflection;

[assembly: AssemblyTitle("BTester")]
[assembly: AssemblyProduct("BTester")]
[assembly: AssemblyCompany("bcetinkayadev")]
[assembly: AssemblyVersion("1.0.0.0")]
namespace BTester {
 internal sealed class Desktop : Form {
    readonly Label title=new Label(), body=new Label(), log=new Label();
    readonly Button start=new Button(), folder=new Button(), view=new Button();
    readonly ProgressBar bar=new ProgressBar();
    string saved;
    bool running;
    static Color Bg=Color.FromArgb(12,21,34),Blue=Color.FromArgb(105,234,207),Ink=Color.FromArgb(174,195,210);
    [STAThread] static void Main(){
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new Desktop());
    }
    public Desktop(){
        AutoScaleDimensions=new SizeF(96,96);AutoScaleMode=AutoScaleMode.Dpi;
        Text="BTester  /  Windows güvenlik denetimi";StartPosition=FormStartPosition.CenterScreen;
        BackColor=Bg;ForeColor=Color.White;ClientSize=new Size(668,440);FormBorderStyle=FormBorderStyle.FixedSingle;MaximizeBox=false;
        Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        Put(new Label(),32,30,570,28,"BTester     /     WINDOWS     •     1.0 RC1",11,Blue,true);
        Put(title,30,81,615,55,"Windows güvenlik denetimi",24,Color.White,true);
        Put(body,33,151,602,94,"80 kontrol başlığı • 8 kategori\r\nYalnızca bu bilgisayarın güvenlik ayarları okunur. İlke ve sistem ayarları değişmez. Sonuçlar cihazda kalır.",12,Ink,false);
        bar.SetBounds(34,244,596,7);bar.Maximum=8;Controls.Add(bar);
        Put(log,33,263,605,61,"Raporlar yerel uygulama verileri içindeki BTester klasörüne kaydedilir.",10,Ink,false);
        MakeButton(start,34,222,"Denetimi başlat",true);
        MakeButton(view,270,175,"Raporu aç",false);
        MakeButton(folder,458,174,"Klasörü aç",false);
        view.Visible=folder.Visible=false;
        Put(new Label(),34,401,600,26,"Açık kaynak  /  MIT     •     Çevrimdışı rapor     •     bcetinkayadev",9,Ink,false);
        start.Click+=async(s,e)=>await Run();
        folder.Click+=(s,e)=>Open(saved);view.Click+=(s,e)=>Open(Path.Combine(saved,"Rapor.html"));
        FormClosing+=(s,e)=>{if(running){e.Cancel=true;log.Text="Geçici dosyalar kaldırılana kadar lütfen bekleyin.";}};
    }
    void Put(Label l,int x,int y,int w,int h,string t,int size,Color c,bool bold) {
        l.SetBounds(x,y,w,h);l.Text=t;l.ForeColor=c;l.Font=new Font("Segoe UI",size,bold?FontStyle.Bold:FontStyle.Regular);Controls.Add(l);
    }
    void MakeButton(Button b,int x,int w,string t,bool main){
        b.SetBounds(x,332,w,48);b.FlatStyle=FlatStyle.Flat;b.FlatAppearance.BorderSize=main?0:1;b.FlatAppearance.BorderColor=Ink;
        b.Text=t;b.BackColor=main?Blue:Bg;b.ForeColor=main?Bg:Color.White;b.Font=new Font("Segoe UI",11,FontStyle.Bold);Controls.Add(b);
    }
    void Open(string path) {
        try{Process.Start(new ProcessStartInfo(path){UseShellExecute=true});}
        catch{MessageBox.Show("Konumu elle açın.\n"+saved,"BTester");}
    }
    async Task Run() {
        running=true;start.Enabled=false;folder.Visible=view.Visible=false;title.Text="Denetim sürüyor";bar.Value=0;
        log.Text="Önceki raporlar korunur. Bazı kurumsal ilke kontrolleri birkaç dakika sürebilir.";
        try {
            var engine=new Engine((n,name)=>Invoke((Action)delegate{body.Text="Aşama "+n+" / 8\r\n"+name;bar.Value=n-1;}));
            Finding[] rows=await Task.Run(()=>engine.Run());
            saved=Engine.Save(rows);bar.Value=8;
            int unknown=rows.Count(x=>x.level=="unknown");
            title.Text=unknown>0?"Rapor hazır • eksik veri var":"Rapor hazır";
            body.Text=rows.Length+" kontrol    /    "+rows.Count(x=>x.level=="high")+" yüksek    /    "+rows.Count(x=>x.level=="review")+" incele    /    "+unknown+" belirsiz\r\nRapor.html ve Ozet.json kaydedildi.";
            log.Text=saved;view.Visible=folder.Visible=true;start.Text="Yeniden denetle";
        } catch(Exception ex) {
            title.Text="Rapor tamamlanamadı";body.Text="Windows erişim izinlerini ve kullanılabilir disk alanını kontrol edin.";log.Text=ex.GetType().Name;
        } finally { running=false;start.Enabled=true; }
    }
 }
}
