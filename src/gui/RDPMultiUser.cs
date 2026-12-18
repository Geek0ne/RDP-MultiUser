// RDPMultiUser.cs — RDP-MultiUser 图形界面
// 封装 src/RDP-MultiUser.ps1 引擎；编译见 build.ps1（csc /target:winexe）
// 无头模式（测试/脚本）：RDP-MultiUser.exe --run <命令> [参数...]
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;

[assembly: System.Reflection.AssemblyVersion("1.0.0.0")]
[assembly: System.Reflection.AssemblyFileVersion("1.0.0.0")]
[assembly: System.Reflection.AssemblyProduct("RDP-MultiUser")]
[assembly: System.Reflection.AssemblyDescription("Multi-user concurrent RDP for Windows client SKUs (RDP Wrapper based)")]
[assembly: System.Reflection.AssemblyCompany("Geek0ne")]
namespace RDPMultiUser
{
    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            if (args.Length >= 2 && string.Equals(args[0], "--run", StringComparison.OrdinalIgnoreCase))
            {
                StringBuilder cmd = new StringBuilder();
                for (int i = 1; i < args.Length; i++) { if (cmd.Length > 0) cmd.Append(' '); cmd.Append(args[i]); }
                Environment.Exit(Engine.RunConsole(cmd.ToString()));
                return;
            }
            if (args.Length >= 2 && string.Equals(args[0], "--ps", StringComparison.OrdinalIgnoreCase))
            {
                StringBuilder cmd2 = new StringBuilder();
                for (int i = 1; i < args.Length; i++) { if (cmd2.Length > 0) cmd2.Append(' '); cmd2.Append(args[i]); }
                Environment.Exit(Engine.RunInline(cmd2.ToString(), delegate(string line) { try { if (Console.Out != null) Console.Out.WriteLine(line); } catch { } }));
                return;
            }
            if (args.Length >= 1 && string.Equals(args[0], "--extract", StringComparison.OrdinalIgnoreCase))
            {
                bool ok = Engine.EnsureRepo();
                try { if (Console.Out != null) Console.Out.WriteLine(ok ? Engine.RepoRoot : "EXTRACT FAILED"); } catch { }
                Environment.Exit(ok ? 0 : 2);
                return;
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            using (MainForm form = new MainForm()) { Application.Run(form); }
        }
    }

    // 引擎：从 EXE 内嵌资源释放运行时 + 调用 PowerShell CLI + 捕获输出
    internal static class Engine
    {
        internal static string RepoRoot;
        internal static string Ps1Path;

        // 运行时固定放在 ProgramData（写不进去时退到本地 AppData）：
        // 与 EXE 所在目录无关，移动/删除 EXE 后已注册的自愈任务依然可用。
        internal static bool EnsureRepo()
        {
            if (Ps1Path != null && File.Exists(Ps1Path)) return true;
            try
            {
                string root = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "RDP-MultiUser", "app");
                Directory.CreateDirectory(root);
                string probe = Path.Combine(root, ".write-test");
                File.WriteAllText(probe, "ok");
                File.Delete(probe);
                RepoRoot = root;
            }
            catch
            {
                RepoRoot = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "RDP-MultiUser", "app");
                Directory.CreateDirectory(RepoRoot);
            }

            try
            {
                for (int i = 0; i < EmbeddedResources.Count; i++)
                {
                    string rel = EmbeddedResources.Names[i].Replace('/', Path.DirectorySeparatorChar);
                    string target = Path.Combine(RepoRoot, rel);
                    string dir = Path.GetDirectoryName(target);
                    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                    byte[] bytes = EmbeddedResources.Get(i);
                    string want = EmbeddedResources.Hashes[i];
                    if (!File.Exists(target) || !string.Equals(HashFile(target), want, StringComparison.OrdinalIgnoreCase))
                        File.WriteAllBytes(target, bytes);
                }
                Ps1Path = Path.Combine(RepoRoot, "src", "RDP-MultiUser.ps1");
                return File.Exists(Ps1Path);
            }
            catch
            {
                Ps1Path = null;
                return false;
            }
        }

        private static string HashFile(string path)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            using (SHA256Managed sha = new SHA256Managed())
                return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
        }

        // 若已存在的自愈任务仍指向旧仓库路径，重注册到当前内嵌运行时
        internal static void EnsureSelfHealPath()
        {
            if (!EnsureRepo()) return;
            string escaped = Ps1Path.Replace("'", "''");
            string probe = "$t=Get-ScheduledTask -TaskName 'RDP-MultiUser SelfHeal' -ErrorAction SilentlyContinue;" +
                           "if(-not $t){'NONE'}else{$a=$t.Actions|Select-Object -First 1;" +
                           "if((($a.Execute|Out-String)+' '+$a.Arguments) -like '*" + escaped + "*'){'OK'}else{'MISMATCH'}}";
            StringBuilder sb = new StringBuilder();
            int rc = RunInline(probe, delegate(string line) { sb.AppendLine(line); });
            if (rc == 0 && sb.ToString().IndexOf("MISMATCH", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                RunCli("SelfHealTask", delegate(string line) { });
            }
        }

        private static ProcessStartInfo NewPsi(string commandLine)
        {
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = "powershell.exe";
            psi.Arguments = commandLine;
            psi.UseShellExecute = false;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.CreateNoWindow = true;
            psi.StandardOutputEncoding = Encoding.UTF8;
            psi.StandardErrorEncoding = Encoding.UTF8;
            return psi;
        }

        private static string WrapCommand(string psBody)
        {
            // 重置 PSModulePath 为系统(Machine)值：剥离宿主进程注入的路径（如 Codex 捆绑的 PS7 模块），
            // 避免 PS 5.1 自动加载到不兼容版本导致 Get-FileHash 等 cmdlet 缺失；并强制 UTF8 输出防中文乱码。
            string reset = "$env:PSModulePath=[Environment]::GetEnvironmentVariable('PSModulePath','Machine');";
            return "-NoProfile -ExecutionPolicy Bypass -Command \"" + reset + " [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; " + psBody + "\"";
        }

        private static int RunPsi(ProcessStartInfo psi, Action<string> onLine)
        {
            int code = 0;
            using (Process p = new Process())
            {
                p.StartInfo = psi;
                p.OutputDataReceived += delegate(object s, DataReceivedEventArgs e) { if (e.Data != null && onLine != null) onLine(e.Data); };
                p.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e) { if (e.Data != null && onLine != null) onLine(e.Data); };
                p.Start();
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                p.WaitForExit();
                code = p.ExitCode;
            }
            return code;
        }

        // 经 CLI 脚本运行命令
        internal static int RunCli(string commandArgs, Action<string> onLine)
        {
            if (!EnsureRepo())
            {
                if (onLine != null) onLine("[错误] 内嵌资源释放失败，未找到引擎脚本 —— 请重新生成 EXE 或检查 ProgramData 写入权限。");
                return 2;
            }
            string psBody = "& '" + Ps1Path + "' " + commandArgs;
            return RunPsi(NewPsi(WrapCommand(psBody)), onLine);
        }

        // 运行内联 PowerShell（不经过 CLI 脚本）
        internal static int RunInline(string psCommand, Action<string> onLine)
        {
            return RunPsi(NewPsi(WrapCommand(psCommand)), onLine);
        }

        // 无头模式：输出到控制台 + 追加日志文件
        internal static int RunConsole(string commandArgs)
        {
            StringBuilder sb = new StringBuilder();
            int code = RunCli(commandArgs, delegate(string line) {
                sb.AppendLine(line);
                try { if (Console.Out != null) Console.Out.WriteLine(line); } catch { }
            });
            try
            {
                string logDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "RDP-MultiUser");
                Directory.CreateDirectory(logDir);
                File.AppendAllText(Path.Combine(logDir, "gui-run.log"), sb.ToString() + Environment.NewLine, Encoding.UTF8);
            }
            catch { }
            return code;
        }
    }

    public class MainForm : Form
    {
        private Label lblListener, lblService, lblVersion, lblPort;
        private Button btnInstall, btnUninstall, btnRefresh, btnVerify, btnStatus;
        private CheckBox chkSelfHeal;
        private TextBox txtLog;
        private bool selfHealLoading;
        private bool busy;

        public MainForm()
        {
            InitializeUi();
            Load += delegate {
                RefreshStatus(false);
                LoadSelfHealState();
                Thread t = new Thread(delegate() { Engine.EnsureSelfHealPath(); });
                t.IsBackground = true;
                t.Start();
            };
        }

        private void InitializeUi()
        {
            this.Text = "RDP-MultiUser 多用户远程桌面";
            this.ClientSize = new Size(780, 620);
            this.MinimumSize = new Size(720, 560);
            this.StartPosition = FormStartPosition.CenterScreen;
            this.Font = new Font("Microsoft YaHei UI", 9F);

            Label lblTitle = new Label();
            lblTitle.AutoSize = true;
            lblTitle.Location = new Point(14, 14);
            lblTitle.Font = new Font("Microsoft YaHei UI", 13F, FontStyle.Bold);
            lblTitle.Text = "RDP-MultiUser —— Windows 客户端版 多用户并发远程桌面";
            this.Controls.Add(lblTitle);

            GroupBox grpStatus = new GroupBox();
            grpStatus.Text = "运行状态";
            grpStatus.Location = new Point(14, 48);
            grpStatus.Size = new Size(752, 92);
            lblListener = new Label(); lblListener.AutoSize = true; lblListener.Location = new Point(18, 28); lblListener.Text = "监听状态：—";
            lblService = new Label(); lblService.AutoSize = true; lblService.Location = new Point(18, 56); lblService.Text = "服务状态：—";
            lblVersion = new Label(); lblVersion.AutoSize = true; lblVersion.Location = new Point(400, 28); lblVersion.Text = "版本支持：—";
            lblPort = new Label(); lblPort.AutoSize = true; lblPort.Location = new Point(400, 56); lblPort.Text = "3389 监听：—";
            grpStatus.Controls.Add(lblListener); grpStatus.Controls.Add(lblService); grpStatus.Controls.Add(lblVersion); grpStatus.Controls.Add(lblPort);
            this.Controls.Add(grpStatus);

            GroupBox grpControl = new GroupBox();
            grpControl.Text = "控制";
            grpControl.Location = new Point(14, 148);
            grpControl.Size = new Size(752, 128);
            btnInstall = new Button(); btnInstall.Location = new Point(18, 28); btnInstall.Size = new Size(360, 42); btnInstall.Text = "启用多用户远程桌面（安装 + 自愈）"; btnInstall.BackColor = Color.FromArgb(222, 244, 222);
            btnUninstall = new Button(); btnUninstall.Location = new Point(392, 28); btnUninstall.Size = new Size(200, 42); btnUninstall.Text = "停用并还原系统";
            btnRefresh = new Button(); btnRefresh.Location = new Point(18, 80); btnRefresh.Size = new Size(180, 34); btnRefresh.Text = "重新生成配置 (Refresh)";
            btnVerify = new Button(); btnVerify.Location = new Point(208, 80); btnVerify.Size = new Size(150, 34); btnVerify.Text = "活体验证";
            btnStatus = new Button(); btnStatus.Location = new Point(368, 80); btnStatus.Size = new Size(150, 34); btnStatus.Text = "刷新状态";
            chkSelfHeal = new CheckBox(); chkSelfHeal.Location = new Point(540, 88); chkSelfHeal.Size = new Size(200, 24); chkSelfHeal.Text = "开机自愈任务";
            grpControl.Controls.Add(btnInstall); grpControl.Controls.Add(btnUninstall); grpControl.Controls.Add(btnRefresh); grpControl.Controls.Add(btnVerify); grpControl.Controls.Add(btnStatus); grpControl.Controls.Add(chkSelfHeal);
            this.Controls.Add(grpControl);

            Label lblHint = new Label();
            lblHint.AutoSize = true;
            lblHint.MaximumSize = new Size(748, 0);
            lblHint.Location = new Point(16, 284);
            lblHint.ForeColor = Color.DimGray;
            lblHint.Text = "提示：安装并启用自愈后，重启电脑多用户远程桌面依然生效（TermService 随开机自动加载补丁），本程序无需开机自启。";
            this.Controls.Add(lblHint);

            Label lblLog = new Label();
            lblLog.AutoSize = true;
            lblLog.Location = new Point(14, 312);
            lblLog.Text = "运行日志：";
            this.Controls.Add(lblLog);

            txtLog = new TextBox();
            txtLog.Multiline = true;
            txtLog.ReadOnly = true;
            txtLog.WordWrap = false;
            txtLog.ScrollBars = ScrollBars.Vertical;
            txtLog.Location = new Point(14, 334);
            txtLog.Size = new Size(752, 272);
            txtLog.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            txtLog.Font = new Font("Consolas", 9F);
            txtLog.BackColor = Color.White;
            this.Controls.Add(txtLog);

            btnInstall.Click += BtnInstall_Click;
            btnUninstall.Click += BtnUninstall_Click;
            btnRefresh.Click += BtnRefresh_Click;
            btnVerify.Click += BtnVerify_Click;
            btnStatus.Click += BtnStatus_Click;
            chkSelfHeal.CheckedChanged += ChkSelfHeal_CheckedChanged;

            AppendLog("RDP-MultiUser 图形界面已启动。");
            AppendLog(Engine.EnsureRepo()
                ? ("内嵌资源已就绪：" + Engine.Ps1Path + "（EXE 可放任意目录）")
                : "错误：内嵌资源释放失败");
            AppendLog("");
        }

        private static string Grab(string text, string key)
        {
            string[] lines = text.Split('\n');
            for (int i = 0; i < lines.Length; i++)
            {
                int idx = lines[i].IndexOf(key, StringComparison.Ordinal);
                if (idx >= 0)
                {
                    int c = lines[i].IndexOf(':', idx);
                    if (c >= 0) return lines[i].Substring(c + 1).Trim();
                }
            }
            return null;
        }

        private void UpdateStatus(string listener, string service, string version, string port)
        {
            if (listener != null) { lblListener.Text = "监听状态：" + listener; lblListener.ForeColor = (listener == "Listening") ? Color.Green : Color.Firebrick; }
            if (service != null) { lblService.Text = "服务状态：" + service; lblService.ForeColor = (service == "Installed") ? Color.Green : Color.Firebrick; }
            if (version != null) { lblVersion.Text = "版本支持：" + version; lblVersion.ForeColor = (version.IndexOf("fully", StringComparison.OrdinalIgnoreCase) >= 0) ? Color.Green : Color.DarkOrange; }
            if (port != null) { lblPort.Text = "3389 监听：" + port; lblPort.ForeColor = (port == "True") ? Color.Green : Color.Firebrick; }
        }

        private void RefreshStatus(bool log)
        {
            Thread t = new Thread(delegate() {
                StringBuilder sb = new StringBuilder();
                Engine.RunCli("Status", delegate(string line) { sb.AppendLine(line); if (log) BeginInvoke((MethodInvoker)delegate { AppendLog(line); }); });
                string text = sb.ToString();
                BeginInvoke((MethodInvoker)delegate { UpdateStatus(Grab(text, "Listener state"), Grab(text, "Service state"), Grab(text, "Version patch"), Grab(text, "3389 监听")); });
            });
            t.IsBackground = true;
            t.Start();
        }

        private void LoadSelfHealState()
        {
            selfHealLoading = true;
            Thread t = new Thread(delegate() {
                StringBuilder sb = new StringBuilder();
                Engine.RunInline("if (Get-ScheduledTask -TaskName 'RDP-MultiUser SelfHeal' -ErrorAction SilentlyContinue) { 'YES' } else { 'NO' }", delegate(string line) { sb.AppendLine(line); });
                bool on = sb.ToString().IndexOf("YES", StringComparison.Ordinal) >= 0;
                BeginInvoke((MethodInvoker)delegate { chkSelfHeal.Checked = on; selfHealLoading = false; });
            });
            t.IsBackground = true;
            t.Start();
        }

        private void AppendLog(string line)
        {
            txtLog.AppendText(line + Environment.NewLine);
            txtLog.SelectionStart = txtLog.TextLength;
            txtLog.ScrollToCaret();
        }

        private void SetButtonsEnabled(bool enabled)
        {
            btnInstall.Enabled = enabled;
            btnUninstall.Enabled = enabled;
            btnRefresh.Enabled = enabled;
            btnVerify.Enabled = enabled;
            btnStatus.Enabled = enabled;
            chkSelfHeal.Enabled = enabled;
        }

        private void StartCommand(string commandArgs, string label)
        {
            if (busy) return;
            busy = true;
            SetButtonsEnabled(false);
            AppendLog("== " + label + "  (" + DateTime.Now.ToString("HH:mm:ss") + ") ==");
            AppendLog("RDP-MultiUser.ps1 " + commandArgs);
            Thread t = new Thread(delegate() {
                int rc;
                try
                {
                    rc = Engine.RunCli(commandArgs, delegate(string line) { BeginInvoke((MethodInvoker)delegate { AppendLog(line); }); });
                }
                catch (Exception ex)
                {
                    rc = -1;
                    BeginInvoke((MethodInvoker)delegate { AppendLog("[异常] " + ex.Message); });
                }
                int result = rc;
                BeginInvoke((MethodInvoker)delegate {
                    AppendLog("-- 完成，退出码 " + result + " --");
                    AppendLog("");
                    busy = false;
                    SetButtonsEnabled(true);
                    RefreshStatus(false);
                    LoadSelfHealState();
                });
            });
            t.IsBackground = true;
            t.Start();
        }

        private void BtnInstall_Click(object sender, EventArgs e) { StartCommand("Install -Yes -SelfHeal", "启用多用户远程桌面（安装 + 自愈）"); }
        private void BtnUninstall_Click(object sender, EventArgs e)
        {
            DialogResult r = MessageBox.Show(this, "将用安装前备份还原系统（ServiceDll / 注册表 / 防火墙 / 计划任务），并停用多用户远程桌面。确定继续？", "停用并还原", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (r == DialogResult.Yes) StartCommand("Uninstall -Yes", "停用并还原");
        }
        private void BtnRefresh_Click(object sender, EventArgs e) { StartCommand("Refresh", "重新生成配置"); }
        private void BtnVerify_Click(object sender, EventArgs e) { StartCommand("Verify", "活体验证"); }
        private void BtnStatus_Click(object sender, EventArgs e) { RefreshStatus(true); }
        private void ChkSelfHeal_CheckedChanged(object sender, EventArgs e)
        {
            if (selfHealLoading || busy) return;
            if (chkSelfHeal.Checked) StartCommand("SelfHealTask", "注册开机自愈任务");
            else StartCommand("SelfHealTask -Remove", "删除开机自愈任务");
        }
    }
}
