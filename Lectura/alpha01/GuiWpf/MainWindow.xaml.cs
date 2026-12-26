using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;

namespace BluetoothAuditor.GuiWpf;

public partial class MainWindow : Window
{
    private readonly List<DeviceRow> _allDevices = new();
    private string _activeFilter = "ALL";
    private string _activeState = "scan";
    private bool _isRunning;
    private Storyboard? _radarStoryboard;
    private Storyboard? _packetStoryboard;

    public MainWindow()
    {
        InitializeComponent();
        Loaded += (_, _) =>
        {
            LoadDevicesFromDb();
            ApplyFilter();
            SetState("scan");
            AppendLog("GYO gata. Testele active sunt doar pentru dispozitive proprii (PoC-Vuln / moto g32 / nRF52840).\r\n");
        };
    }

    // ---------------------- UI state ----------------------

    private void SetState(string state)
    {
        _activeState = state;
        ScanPanel.Visibility = state == "scan" ? Visibility.Visible : Visibility.Collapsed;
        ConnectingPanel.Visibility = state == "connecting" ? Visibility.Visible : Visibility.Collapsed;
        FindingsPanel.Visibility = state == "findings" ? Visibility.Visible : Visibility.Collapsed;

        StyleStateButton(StateScanBtn, state == "scan");
        StyleStateButton(StateConnectingBtn, state == "connecting");
        StyleStateButton(StateFindingsBtn, state == "findings");

        if (state == "scan") StartRadar(); else StopRadar();
        if (state == "connecting") StartPacket(); else StopPacket();
    }

    private void StyleStateButton(Button btn, bool active)
    {
        btn.Background = active ? new SolidColorBrush(Color.FromArgb(0x33, 0x22, 0xD3, 0xEE)) : (Brush)FindResource("BgSurfaceElevatedBrush");
        btn.BorderBrush = active ? (Brush)FindResource("AccentBleBrush") : (Brush)FindResource("BorderStrongBrush");
        btn.Foreground = active ? (Brush)FindResource("AccentBleBrush") : (Brush)FindResource("TextSecondaryBrush");
    }

    private void StyleFilterButton(Button btn, bool active)
    {
        btn.Background = active ? new SolidColorBrush(Color.FromArgb(0xFF, 0x1F, 0x29, 0x37)) : (Brush)FindResource("BgSurfaceElevatedBrush");
        btn.Foreground = active ? (Brush)FindResource("TextPrimaryBrush") : (Brush)FindResource("TextSecondaryBrush");
    }

    private void StartRadar()
    {
        _radarStoryboard?.Stop();
        var anim = new DoubleAnimation(0, 360, TimeSpan.FromSeconds(3.2)) { RepeatBehavior = RepeatBehavior.Forever };
        Storyboard.SetTarget(anim, RadarLine);
        Storyboard.SetTargetProperty(anim, new PropertyPath("(UIElement.RenderTransform).(RotateTransform.Angle)"));
        _radarStoryboard = new Storyboard();
        _radarStoryboard.Children.Add(anim);
        _radarStoryboard.Begin();
    }

    private void StopRadar() => _radarStoryboard?.Stop();

    private void StartPacket()
    {
        _packetStoryboard?.Stop();
        var anim = new DoubleAnimation
        {
            From = 0,
            To = 480,
            Duration = TimeSpan.FromSeconds(1.4),
            RepeatBehavior = RepeatBehavior.Forever
        };
        Storyboard.SetTarget(anim, PacketDot);
        Storyboard.SetTargetProperty(anim, new PropertyPath("(Canvas.Left)"));
        _packetStoryboard = new Storyboard();
        _packetStoryboard.Children.Add(anim);
        _packetStoryboard.Begin();
    }

    private void StopPacket() => _packetStoryboard?.Stop();

    // ---------------------- Data loading ----------------------

    private void ReloadDb_Click(object sender, RoutedEventArgs e) => LoadDevicesFromDb();

    private void LoadDevicesFromDb()
    {
        try
        {
            string dbPath = Path.Combine(AppContext.BaseDirectory, "devices_db.json");
            _allDevices.Clear();
            if (File.Exists(dbPath))
            {
                string json = File.ReadAllText(dbPath);
                var records = JsonSerializer.Deserialize<List<BluetoothDeviceRecord>>(json) ?? new List<BluetoothDeviceRecord>();
                foreach (var r in records.OrderByDescending(x => x.LastConnected).ThenByDescending(x => x.Advertisement?.LastRssi ?? -999))
                {
                    _allDevices.Add(DeviceRow.FromRecord(r));
                }
            }
            ApplyFilter();
            FooterText.Text = File.Exists(Path.Combine(AppContext.BaseDirectory, "devices_db.json"))
                ? $"DB: {Path.Combine(AppContext.BaseDirectory, "devices_db.json")}"
                : "devices_db.json nu există încă. Rulează un scan.";
        }
        catch (Exception ex)
        {
            AppendLog($"[GUI] Eroare la încărcare devices_db.json: {ex.Message}\r\n");
        }
    }

    private void LoadReport_Click(object sender, RoutedEventArgs e) => LoadReportFromDisk();

    private void LoadReportFromDisk()
    {
        try
        {
            string reportPath = Path.Combine(AppContext.BaseDirectory, "raport.json");
            if (!File.Exists(reportPath))
            {
                FindingsSummaryText.Text = "raport.json nu există încă. Rulează cu --report.";
                return;
            }

            string json = File.ReadAllText(reportPath);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            int devices = root.TryGetProperty("Summary", out var s) && s.TryGetProperty("Devices", out var d) ? d.GetInt32() : 0;
            int pass = s.ValueKind != JsonValueKind.Undefined && s.TryGetProperty("Pass", out var p) ? p.GetInt32() : 0;
            int fail = s.ValueKind != JsonValueKind.Undefined && s.TryGetProperty("Fail", out var f) ? f.GetInt32() : 0;
            int info = s.ValueKind != JsonValueKind.Undefined && s.TryGetProperty("Info", out var i) ? i.GetInt32() : 0;
            int confirmed = s.ValueKind != JsonValueKind.Undefined && s.TryGetProperty("ConfirmedRisks", out var c) ? c.GetInt32() : 0;
            FindingsSummaryText.Text = $"Dispozitive: {devices} | Pass: {pass} | Fail: {fail} | Info: {info} | Riscuri confirmate: {confirmed}";

            var checks = new List<CheckRow>();
            var hyps = new List<HypothesisRow>();
            string? selectedMac = (DeviceList.SelectedItem as DeviceRow)?.MacAddress;

            if (root.TryGetProperty("Devices", out var devs) && devs.ValueKind == JsonValueKind.Array)
            {
                JsonElement? chosen = null;
                foreach (var dev in devs.EnumerateArray())
                {
                    string mac = dev.TryGetProperty("MacAddress", out var m) ? m.GetString() ?? "" : "";
                    if (selectedMac != null && string.Equals(mac, selectedMac, StringComparison.OrdinalIgnoreCase))
                    {
                        chosen = dev;
                        break;
                    }
                    chosen ??= dev;
                }

                if (chosen.HasValue)
                {
                    var dev = chosen.Value;
                    if (dev.TryGetProperty("Checks", out var checksEl) && checksEl.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var ch in checksEl.EnumerateArray())
                        {
                            checks.Add(new CheckRow
                            {
                                Id = GetString(ch, "Id"),
                                Title = GetString(ch, "Title"),
                                Status = GetString(ch, "Status"),
                                Severity = GetString(ch, "Severity"),
                                Evidence = GetString(ch, "Evidence")
                            });
                        }
                    }
                    if (dev.TryGetProperty("Risks", out var risksEl) && risksEl.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var r in risksEl.EnumerateArray())
                        {
                            hyps.Add(new HypothesisRow
                            {
                                RuleId = GetString(r, "Id"),
                                Cve = GetString(r, "Cve"),
                                Name = GetString(r, "Title"),
                                Confidence = GetString(r, "Confidence"),
                                MatchedSignalsText = r.TryGetProperty("Signals", out var sigs) && sigs.ValueKind == JsonValueKind.Array
                                    ? string.Join("; ", sigs.EnumerateArray().Select(x => x.GetString()).Where(x => !string.IsNullOrWhiteSpace(x)))
                                    : ""
                            });
                        }
                    }
                }
            }

            ChecksList.ItemsSource = checks;
            HypothesesList.ItemsSource = hyps;
        }
        catch (Exception ex)
        {
            FindingsSummaryText.Text = "Eroare la citirea raportului.";
            AppendLog($"[GUI] Eroare raport: {ex.Message}\r\n");
        }
    }

    private static string GetString(JsonElement el, string name)
        => el.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";

    private void ApplyFilter()
    {
        IEnumerable<DeviceRow> rows = _allDevices;
        if (_activeFilter == "BLE") rows = rows.Where(d => d.Transport.Contains("BLE", StringComparison.OrdinalIgnoreCase));
        else if (_activeFilter == "BREDR") rows = rows.Where(d => d.Transport.Contains("BR/EDR", StringComparison.OrdinalIgnoreCase) || d.Transport.Contains("Classic", StringComparison.OrdinalIgnoreCase));

        var list = rows.ToList();
        DeviceList.ItemsSource = list;
        DeviceCountText.Text = $"{list.Count} dispozitive afișate / {_allDevices.Count} în DB";
        StyleFilterButton(FilterAllBtn, _activeFilter == "ALL");
        StyleFilterButton(FilterBleBtn, _activeFilter == "BLE");
        StyleFilterButton(FilterBredrBtn, _activeFilter == "BREDR");
    }

    private void Filter_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button b && b.Tag is string tag)
        {
            _activeFilter = tag;
            ApplyFilter();
        }
    }

    private void State_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button b && b.Tag is string tag)
            SetState(tag);
    }

    private void DeviceList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DeviceList.SelectedItem is DeviceRow row)
        {
            if (string.IsNullOrWhiteSpace(TargetBox.Text))
                TargetBox.Text = row.MacAddress;
            ConnectingTargetText.Text = $"Țintă: {row.Name} ({row.MacAddress})";
            TargetCardText.Text = row.Transport;
        }
    }

    // ---------------------- Command building ----------------------

    private List<string> BuildBaseArgs(bool includeScan = true, bool includeTarget = true)
    {
        var args = new List<string>();
        bool noScan = NoScanCheck.IsChecked == true;
        if (includeScan)
        {
            if (noScan) args.Add("--no-scan");
            else args.Add($"--scan={Math.Clamp(ParseInt(ScanSecondsBox.Text, 10), 1, 300)}");
        }
        if (includeTarget && !string.IsNullOrWhiteSpace(TargetBox.Text))
            args.Add($"--target={TargetBox.Text.Trim()}");
        if (!string.IsNullOrWhiteSpace(TimeoutBox.Text))
            args.Add($"--timeout={Math.Clamp(ParseInt(TimeoutBox.Text, 15), 1, 120)}");
        if (!string.IsNullOrWhiteSpace(EnumTimeoutBox.Text))
            args.Add($"--enum-timeout={Math.Clamp(ParseInt(EnumTimeoutBox.Text, 15), 1, 120)}");
        if (DebugCheck.IsChecked == true) args.Add("--debug");
        return args;
    }

    private static int ParseInt(string? text, int fallback)
        => int.TryParse(text?.Trim(), out int v) ? v : fallback;

    private async void Whisper_Click(object sender, RoutedEventArgs e)
    {
        var args = BuildBaseArgs(includeScan: true, includeTarget: true);
        args.Add("--whisper");
        await RunCommandAsync(args, "whisper");
    }

    private async void Scan_Click(object sender, RoutedEventArgs e)
    {
        var args = BuildBaseArgs(includeScan: true, includeTarget: true);
        SetState("scan");
        await RunCommandAsync(args, "scan");
    }

    private async void Recon_Click(object sender, RoutedEventArgs e)
    {
        var args = BuildBaseArgs(includeScan: true, includeTarget: true);
        args.Add("--recon");
        SetState("scan");
        await RunCommandAsync(args, "recon");
    }

    private async void Active_Click(object sender, RoutedEventArgs e)
    {
        var args = BuildBaseArgs(includeScan: true, includeTarget: true);
        args.Add("--recon");
        args.Add("--active-scan");
        args.Add("--report");
        SetState("connecting");
        await RunCommandAsync(args, "active");
    }

    private async void Poc_Click(object sender, RoutedEventArgs e)
    {
        var args = BuildBaseArgs(includeScan: true, includeTarget: true);
        if (string.IsNullOrWhiteSpace(TargetBox.Text))
        {
            AppendLog("[GUI] Pentru PoC manual setează --target (MAC sau fragment unic).\r\n");
            return;
        }
        args.Add("--whisper-poc");
        if (!string.IsNullOrWhiteSpace(ModelIdBox.Text))
            args.Add($"--model-id={ModelIdBox.Text.Trim()}");
        if (EncryptedOnlyCheck.IsChecked == true)
            args.Add("--whisper-encrypted-only");
        args.Add("--report");
        SetState("connecting");
        await RunCommandAsync(args, "poc");
    }

    private async void Report_Click(object sender, RoutedEventArgs e)
    {
        var args = BuildBaseArgs(includeScan: false, includeTarget: true);
        args.Insert(0, "--no-scan");
        args.Add("--report");
        await RunCommandAsync(args, "report");
    }

    private async void SelfTest_Click(object sender, RoutedEventArgs e)
    {
        SetState("findings");
        await RunCommandAsync(new List<string> { "--report-selftest" }, "selftest");
        await RunCommandAsync(new List<string> { "--whisper-selftest" }, "selftest");
    }

    // ---------------------- Execution ----------------------

    private async Task RunCommandAsync(List<string> args, string mode)
    {
        if (_isRunning) return;
        _isRunning = true;
        SetBusy(true, "dotnet run -- " + string.Join(" ", args));
        CommandPreviewText.Text = "Comandă: dotnet run -- " + string.Join(" ", args);
        AppendLog($"\r\n> dotnet run -- {string.Join(" ", args)}\r\n");

        var originalOut = Console.Out;
        var originalErr = Console.Error;
        var writer = new TextBoxWriter(AppendLog);
        Console.SetOut(writer);
        Console.SetError(writer);

        try
        {
            int code = await Task.Run(() => Program.RunCliAsync(args.ToArray()));
            AppendLog($"\r\n[GUI] Comandă terminată cu codul {code}.\r\n");
        }
        catch (Exception ex)
        {
            AppendLog($"\r\n[GUI] Eroare: {ex}\r\n");
        }
        finally
        {
            writer.FlushBuffer();
            Console.SetOut(originalOut);
            Console.SetError(originalErr);
            _isRunning = false;
            SetBusy(false, "Gata.");
            LoadDevicesFromDb();
            LoadReportFromDisk();
            if (mode == "active" || mode == "poc" || mode == "whisper" || mode == "report" || mode == "selftest")
                SetState("findings");
            else
                SetState("scan");
        }
    }

    private void SetBusy(bool busy, string status)
    {
        HeaderStatusText.Text = status;
        LogStatusText.Text = busy ? "running" : "idle";
        FooterText.Text = status;
        RunProgress.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        RunProgress.IsIndeterminate = busy;
        StatusDot.Fill = busy ? (Brush)FindResource("AccentBredrBrush") : (Brush)FindResource("SevPassBrush");

        foreach (var b in new[] { BtnWhisper, BtnScan, BtnRecon, BtnActive, BtnPoc, BtnReport, BtnSelfTest })
            b.IsEnabled = !busy;
    }

    private void AppendLog(string text)
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.BeginInvoke(() => AppendLog(text));
            return;
        }
        LogBox.AppendText(text);
        if (LogBox.Text.Length > 120000)
            LogBox.Text = LogBox.Text.Substring(LogBox.Text.Length - 90000);
        LogBox.CaretIndex = LogBox.Text.Length;
        LogBox.ScrollToEnd();
    }

    private void ClearLog_Click(object sender, RoutedEventArgs e) => LogBox.Clear();

    private void OpenOutput_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            string dir = AppContext.BaseDirectory;
            Directory.CreateDirectory(dir);
            Process.Start(new ProcessStartInfo { FileName = dir, UseShellExecute = true });
        }
        catch (Exception ex)
        {
            AppendLog($"[GUI] Nu pot deschide folderul: {ex.Message}\r\n");
        }
    }

    // ---------------------- View models ----------------------

    private sealed class DeviceRow
    {
        public string MacAddress { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public string Transport { get; set; } = string.Empty;
        public string LastScanMode { get; set; } = string.Empty;
        public int? Rssi { get; set; }
        public string RssiText => Rssi.HasValue ? $"{Rssi} dBm" : "RSSI n/a";

        public static DeviceRow FromRecord(BluetoothDeviceRecord r)
        {
            return new DeviceRow
            {
                MacAddress = r.MacAddress,
                Name = string.IsNullOrWhiteSpace(r.Name) ? "(fara nume)" : r.Name,
                Transport = r.Security?.ConnectionType ?? "Unknown",
                LastScanMode = string.IsNullOrWhiteSpace(r.LastScanMode) ? "Passive" : r.LastScanMode,
                Rssi = r.Advertisement?.LastRssi
            };
        }
    }

    private sealed class CheckRow
    {
        public string Id { get; set; } = string.Empty;
        public string Title { get; set; } = string.Empty;
        public string Status { get; set; } = string.Empty;
        public string Severity { get; set; } = string.Empty;
        public string Evidence { get; set; } = string.Empty;
        public Brush StatusBrush => Status switch
        {
            "Fail" => new SolidColorBrush(Color.FromRgb(0xEF, 0x44, 0x44)),
            "Pass" => new SolidColorBrush(Color.FromRgb(0x10, 0xB9, 0x81)),
            _ => new SolidColorBrush(Color.FromRgb(0xEA, 0xB7, 0x08))
        };
    }

    private sealed class HypothesisRow
    {
        public string RuleId { get; set; } = string.Empty;
        public string Cve { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public string Confidence { get; set; } = string.Empty;
        public string MatchedSignalsText { get; set; } = string.Empty;
    }

    private sealed class TextBoxWriter : TextWriter
    {
        private readonly Action<string> _sink;
        private readonly StringBuilder _buffer = new();
        private readonly object _lock = new();

        public TextBoxWriter(Action<string> sink) => _sink = sink;
        public override Encoding Encoding => Encoding.UTF8;

        public override void Write(char value)
        {
            lock (_lock)
            {
                _buffer.Append(value);
                if (value == '\n') FlushBuffer();
            }
        }

        public override void Write(string? value)
        {
            if (value == null) return;
            lock (_lock)
            {
                _buffer.Append(value);
                if (value.Contains('\n')) FlushBuffer();
            }
        }

        public override void WriteLine(string? value)
        {
            lock (_lock)
            {
                _buffer.AppendLine(value);
                FlushBuffer();
            }
        }

        public void FlushBuffer()
        {
            string text;
            lock (_lock)
            {
                if (_buffer.Length == 0) return;
                text = _buffer.ToString();
                _buffer.Clear();
            }
            _sink(text);
        }
    }
}
