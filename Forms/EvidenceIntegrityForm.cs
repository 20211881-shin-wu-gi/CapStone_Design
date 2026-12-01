using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace MSIRiskAnalyzer;

// 기준 증거 수집 및 파일 무결성 재검사 창
public sealed class EvidenceIntegrityForm : Form
{
    private readonly List<EvidenceIntegrityTarget> targets = new();

    private readonly DataGridView grid = new();
    private readonly TextBox output = new();
    private readonly Label statusLabel = new();

    private readonly ComboBox kindBox = new();

    private readonly Button addButton;
    private readonly Button pathButton;
    private readonly Button resetButton;
    private readonly Button captureButton;
    private readonly Button verifyButton;
    private readonly Button exportButton;

    private EvidenceIntegritySession? session;

    private bool busy;

    public EvidenceIntegritySessionResult? LatestResult
        { get; private set; }

    public EvidenceIntegrityForm(string selectedMsiPath = "")
    {
        // 기존 화면 초기화 이후 공통 스타일 적용
        Load += (_, _) => UiAnalysisFormStyle.Apply(this);

        Text = "Evidence Integrity Analyzer";

        ClientSize = new Size(1160, 780);
        MinimumSize = new Size(1000, 650);

        StartPosition = FormStartPosition.CenterParent;
        BackColor = Color.FromArgb(11, 18, 32);
        ForeColor = Color.White;

        Font = new Font("Malgun Gothic", 10);

        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(16),
            ColumnCount = 1,
            RowCount = 5
        };

        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 45));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 50));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 40));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 60));

        var title = new Label
        {
            Text = "SHA-256 Evidence Integrity Verification",
            Dock = DockStyle.Fill,
            Font = new Font("Segoe UI", 19, FontStyle.Bold)
        };

        root.Controls.Add(title, 0, 0);

        var toolbar = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            WrapContents = false,
            AutoScroll = true
        };

        kindBox.DropDownStyle = ComboBoxStyle.DropDownList;
        kindBox.Width = 155;

        foreach (var kind in Enum.GetValues<EvidenceFileKind>())
        {
            if (kind != EvidenceFileKind.Unknown)
                kindBox.Items.Add(kind);
        }

        kindBox.SelectedItem = EvidenceFileKind.CustomActionFile;

        toolbar.Controls.Add(kindBox);

        addButton = MakeButton("파일 추가", 100);
        pathButton = MakeButton("경로 입력", 100);
        resetButton = MakeButton("대상 초기화", 110);
        captureButton = MakeButton("기준 수집", 110);
        verifyButton = MakeButton("무결성 재검사", 135);
        exportButton = MakeButton("보고서 저장", 115);

        toolbar.Controls.Add(addButton);
        toolbar.Controls.Add(pathButton);
        toolbar.Controls.Add(resetButton);
        toolbar.Controls.Add(captureButton);
        toolbar.Controls.Add(verifyButton);
        toolbar.Controls.Add(exportButton);

        root.Controls.Add(toolbar, 0, 1);

        statusLabel.Text = "Status: NotAnalyzed";
        statusLabel.Dock = DockStyle.Fill;
        statusLabel.ForeColor = Color.LightSkyBlue;

        root.Controls.Add(statusLabel, 0, 2);

        grid.Dock = DockStyle.Fill;
        grid.ReadOnly = true;
        grid.AllowUserToAddRows = false;
        grid.AllowUserToDeleteRows = false;
        grid.RowHeadersVisible = false;
        grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;

        grid.BackgroundColor = Color.FromArgb(23, 35, 56);
        grid.BorderStyle = BorderStyle.None;
        grid.AutoSizeColumnsMode =
            DataGridViewAutoSizeColumnsMode.Fill;

        grid.DefaultCellStyle.BackColor =
            Color.FromArgb(23, 35, 56);

        grid.DefaultCellStyle.ForeColor = Color.White;

        grid.Columns.Add("Kind", "증거 종류");
        grid.Columns.Add("Path", "파일 경로");
        grid.Columns.Add("Baseline", "기준 수집");
        grid.Columns.Add("Current", "현재 수집");
        grid.Columns.Add("Comparison", "비교 결과");

        grid.Columns[1].FillWeight = 260;

        root.Controls.Add(grid, 0, 3);

        output.Dock = DockStyle.Fill;
        output.Multiline = true;
        output.ReadOnly = true;
        output.ScrollBars = ScrollBars.Both;
        output.WordWrap = false;

        output.BackColor = Color.FromArgb(23, 35, 56);
        output.ForeColor = Color.White;
        output.Font = new Font("Consolas", 10);

        root.Controls.Add(output, 0, 4);

        Controls.Add(root);

        addButton.Click += (_, _) => AddFiles();
        pathButton.Click += (_, _) => AddPathDirectly();
        resetButton.Click += (_, _) => ResetTargets();

        captureButton.Click += async (_, _) =>
            await CaptureAsync();

        verifyButton.Click += async (_, _) =>
            await VerifyAsync();

        exportButton.Click += (_, _) => ExportReport();

        // 메인 화면에서 선택한 MSI를 기본 대상으로 등록
        if (!string.IsNullOrWhiteSpace(selectedMsiPath))
        {
            AddTarget(
                selectedMsiPath,
                EvidenceFileKind.MsiPackage);
        }

        RefreshGrid();
        UpdateButtons();
    }

    private static Button MakeButton(
        string text,
        int width)
    {
        var button = new Button
        {
            Text = text,
            Width = width,
            Height = 34,
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.White
        };

        button.FlatAppearance.BorderSize = 0;

        return button;
    }

    private void AddFiles()
    {
        if (busy || session != null)
            return;

        if (kindBox.SelectedItem is not EvidenceFileKind kind)
            return;

        using var dialog = new OpenFileDialog
        {
            Title = "무결성 검사 대상 파일 선택",
            Filter = "모든 파일 (*.*)|*.*",
            Multiselect = true,
            CheckFileExists = true
        };

        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;

        foreach (string path in dialog.FileNames)
        {
            if (targets.Count >=
                EvidenceIntegritySessionAnalyzer.DefaultMaxTargets)
            {
                MessageBox.Show(
                    this,
                    "최대 32개 파일까지 등록할 수 있습니다.");

                break;
            }

            AddTarget(path, kind);
        }

        RefreshGrid();
        UpdateButtons();
    }

    // 접근 제한 파일도 경로 문자열로 검사 대상에 등록
    // 파일 접근 권한을 변경하거나 우회하지 않음
    private void AddPathDirectly()
    {
        if (busy || session != null)
            return;

        if (kindBox.SelectedItem is not EvidenceFileKind kind)
            return;

        if (targets.Count >=
            EvidenceIntegritySessionAnalyzer.DefaultMaxTargets)
        {
            MessageBox.Show(
                this,
                "최대 32개 파일까지 등록할 수 있습니다.");

            return;
        }

        using var dialog = new Form
        {
            Text = "증거 파일 경로 직접 입력",
            ClientSize = new Size(760, 170),
            StartPosition = FormStartPosition.CenterParent,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            BackColor = Color.FromArgb(11, 18, 32),
            ForeColor = Color.White,
            Font = new Font("Malgun Gothic", 10)
        };

        var label = new Label
        {
            Text = "검사할 파일의 전체 경로를 입력하세요.",
            Location = new Point(15, 15),
            Size = new Size(730, 25)
        };

        var pathBox = new TextBox
        {
            Location = new Point(15, 45),
            Size = new Size(730, 30),
            MaxLength = 32767,
            BackColor = Color.FromArgb(23, 35, 56),
            ForeColor = Color.White
        };

        var description = new Label
        {
            Text = "파일 접근 권한은 변경하지 않으며 실제 검사는 기준 수집 시 수행합니다.",
            Location = new Point(15, 80),
            Size = new Size(730, 28),
            ForeColor = Color.LightSkyBlue
        };

        var okButton = MakeButton("등록", 100);
        okButton.Location = new Point(535, 120);
        okButton.DialogResult = DialogResult.OK;

        var cancelButton = MakeButton("취소", 100);
        cancelButton.Location = new Point(645, 120);
        cancelButton.DialogResult = DialogResult.Cancel;

        dialog.Controls.Add(label);
        dialog.Controls.Add(pathBox);
        dialog.Controls.Add(description);
        dialog.Controls.Add(okButton);
        dialog.Controls.Add(cancelButton);

        dialog.AcceptButton = okButton;
        dialog.CancelButton = cancelButton;
        dialog.ActiveControl = pathBox;

        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;

        string path = pathBox.Text.Trim();

        // 로컬 드라이브의 절대 경로만 입력 허용
        // 상세 경로 검증은 기존 SHA-256 분석기가 수행
        if (path.Length < 4 ||
            !((path[0] >= 'A' && path[0] <= 'Z') ||
              (path[0] >= 'a' && path[0] <= 'z')) ||
            path[1] != ':' ||
            path[2] != '\\' ||
            path.Any(char.IsControl))
        {
            MessageBox.Show(
                this,
                "로컬 파일의 전체 절대 경로를 입력하세요.");

            return;
        }

        // File.Exists를 사용하지 않음
        // 접근 제한 파일을 존재하지 않는 파일로 오판하지 않기 위함
        AddTarget(path, kind);

        RefreshGrid();
        UpdateButtons();
    }

    private void AddTarget(
        string path,
        EvidenceFileKind kind)
    {
        if (targets.Any(x =>
            x.FileKind == kind &&
            string.Equals(
                x.FilePath,
                path,
                StringComparison.OrdinalIgnoreCase)))
        {
            return;
        }

        targets.Add(new EvidenceIntegrityTarget
        {
            FilePath = path,
            FileKind = kind
        });
    }

    private void ResetTargets()
    {
        if (busy)
            return;

        if (session != null &&
            MessageBox.Show(
                this,
                "기존 기준 스냅샷과 검사 결과를 삭제하시겠습니까?",
                "기준 초기화",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning) != DialogResult.Yes)
        {
            return;
        }

        targets.Clear();

        session = null;
        LatestResult = null;

        output.Clear();
        statusLabel.Text = "Status: NotAnalyzed";

        RefreshGrid();
        UpdateButtons();
    }

    private async Task CaptureAsync()
    {
        if (busy || targets.Count == 0 || session != null)
            return;

        // UI 스레드에서 입력 목록 복사
        var capturedTargets = targets.ToArray();

        await RunAsync(() =>
            EvidenceIntegritySessionAnalyzer.CaptureBaseline(
                capturedTargets));
    }

    private async Task VerifyAsync()
    {
        if (busy || session == null)
            return;

        var baselineSession = session;

        await RunAsync(() =>
            EvidenceIntegritySessionAnalyzer.Verify(
                baselineSession));
    }

    private async Task RunAsync(
        Func<EvidenceIntegritySessionResult> operation)
    {
        busy = true;

        UpdateButtons();

        statusLabel.Text = "Status: Processing...";

        // 실패 시 이전 검사 결과를 최신 결과로 표시하지 않음
        LatestResult = null;
        output.Clear();

        try
        {
            var result = await Task.Run(operation);

            LatestResult = result;
            session = result.Session;

            statusLabel.Text =
                $"Status: {result.Status} | " +
                $"Match: {result.MatchCount} | " +
                $"Mismatch: {result.MismatchCount} | " +
                $"Unavailable: {result.UnavailableCount}";

            statusLabel.ForeColor = result.Status switch
            {
                EvidenceIntegritySessionStatus.AllMatched =>
                    Color.LightGreen,

                EvidenceIntegritySessionStatus.ChangesDetected =>
                    Color.LightCoral,

                EvidenceIntegritySessionStatus.Partial =>
                    Color.Khaki,

                _ => Color.LightSkyBlue
            };

            output.Text =
                EvidenceIntegrityFormatter.Format(result);
        }
        catch (Exception ex)
        {
            statusLabel.Text = "Status: AnalysisError";

            output.Text =
                "무결성 분석 실패: " + ex.GetType().Name;
        }
        finally
        {
            busy = false;

            RefreshGrid();
            UpdateButtons();
        }
    }

    private void RefreshGrid()
    {
        grid.Rows.Clear();

        if (session == null)
        {
            foreach (var target in targets)
            {
                grid.Rows.Add(
                    target.FileKind,
                    target.FilePath,
                    "NotCollected",
                    "NotCollected",
                    "NotCompared");
            }

            return;
        }

        foreach (var baseline in session.Baselines)
        {
            var comparison = LatestResult?.Comparisons
                .FirstOrDefault(x =>
                    x.Baseline?.SnapshotId ==
                    baseline.SnapshotId);

            grid.Rows.Add(
                baseline.FileKind,
                baseline.FilePath,
                baseline.CollectionStatus,
                comparison?.Current?.CollectionStatus.ToString()
                    ?? "NotCollected",
                comparison?.Status.ToString()
                    ?? "NotCompared");
        }
    }

    private void UpdateButtons()
    {
        kindBox.Enabled = !busy && session == null;
        addButton.Enabled = !busy && session == null;
        pathButton.Enabled = !busy && session == null;

        resetButton.Enabled = !busy;

        captureButton.Enabled =
            !busy &&
            session == null &&
            targets.Count > 0;

        verifyButton.Enabled =
            !busy &&
            session != null &&
            session.CollectedBaselineCount > 0;

        exportButton.Enabled =
            !busy && LatestResult != null;
    }

    // 메인 분석 대상과 동일한 MSI 경로가 수집 목록에 있는지 확인
    public bool MatchesMsiPath(string path)
    {
        if (LatestResult?.Session == null ||
            string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        var packages = LatestResult.Session.Baselines
            .Where(x => x.FileKind == EvidenceFileKind.MsiPackage)
            .ToArray();

        return packages.Length == 1 &&
            packages[0].HashCollected &&
            string.Equals(
                packages[0].FilePath,
                path,
                StringComparison.OrdinalIgnoreCase);
    }

    private void ExportReport()
    {
        if (busy || LatestResult == null)
            return;

        using var dialog = new SaveFileDialog
        {
            Title = "무결성 분석 보고서 저장",
            Filter = "TXT 보고서 (*.txt)|*.txt|HTML 보고서 (*.html)|*.html",
            FileName = "Evidence_Integrity_Report",
            AddExtension = true,
            OverwritePrompt = true
        };

        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;

        try
        {
            string destination =
                Path.GetFullPath(dialog.FileName);

            // 원본 증거를 보고서로 덮어쓰지 않도록 제한
            // 신규 파일만 생성하여 기존 파일 및 링크 덮어쓰기 방지
            if (File.Exists(destination) ||
                Directory.Exists(destination))
            {
                MessageBox.Show(
                    this,
                    "기존 파일이 아닌 새로운 파일명을 사용하세요.");

                return;
            }

            string extension =
                Path.GetExtension(destination);

            if (!extension.Equals(
                    ".txt", StringComparison.OrdinalIgnoreCase) &&
                !extension.Equals(
                    ".html", StringComparison.OrdinalIgnoreCase))
            {
                MessageBox.Show(
                    this,
                    "TXT 또는 HTML 확장자를 사용하세요.");

                return;
            }

            string summary =
                EvidenceIntegrityFormatter.FormatSummary(
                    LatestResult);

            string evidence =
                EvidenceIntegrityFormatter.Format(
                    LatestResult);

            string limitations =
                EvidenceIntegrityFormatter.FormatLimitations(
                    LatestResult);

            // 기존 ReportExporter는 임시 파일에만 출력
            string tempPath = Path.GetTempFileName();

            try
            {
                if (extension.Equals(
                    ".html", StringComparison.OrdinalIgnoreCase))
                {
                    ReportExporter.ExportHtml(
                        tempPath,
                        summary,
                        evidence,
                        limitations);
                }
                else
                {
                    ReportExporter.ExportText(
                        tempPath,
                        summary,
                        evidence,
                        limitations);
                }

                // CreateNew로 기존 파일 덮어쓰기 방지
                using var source = File.OpenRead(tempPath);

                using var target = new FileStream(
                    destination,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None);

                source.CopyTo(target);
            }
            finally
            {
                File.Delete(tempPath);
            }

            MessageBox.Show(
                this,
                "무결성 보고서 저장 완료");
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                this,
                "보고서 저장 실패: " + ex.GetType().Name);
        }
    }

    protected override void OnFormClosing(
        FormClosingEventArgs e)
    {
        if (busy)
        {
            e.Cancel = true;

            MessageBox.Show(
                this,
                "현재 무결성 분석이 진행 중입니다.");

            return;
        }

        base.OnFormClosing(e);
    }
}
