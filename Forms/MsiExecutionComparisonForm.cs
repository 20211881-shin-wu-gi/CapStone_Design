using System.Drawing;
using System.Windows.Forms;

namespace MSIRiskAnalyzer;

// 독립적인 설치 및 복구 비교 분석 창
public sealed class MsiExecutionComparisonForm : Form
{
    private static readonly Color Background =
        Color.FromArgb(11, 18, 32);

    private static readonly Color Surface =
        Color.FromArgb(23, 35, 56);

    private static readonly Color Primary =
        Color.FromArgb(248, 250, 252);

    private readonly TextBox msiBox = new();
    private readonly TextBox installBox = new();
    private readonly TextBox repairBox = new();

    private readonly CheckBox sysmonCheck = new();

    private readonly DateTimePicker installStart = new();
    private readonly DateTimePicker installEnd = new();
    private readonly DateTimePicker repairStart = new();
    private readonly DateTimePicker repairEnd = new();

    private readonly TextBox outputBox = new();
    private readonly Label statusLabel = new();

    private readonly Button analyzeButton;
    private readonly Button exportButton;

    private readonly List<Control> inputControls = new();

    private bool busy;

    private string reportSummary = "";
    private string reportEvidence = "";
    private string reportLimitations = "";

    public MsiExecutionExtendedResult? LatestResult
        { get; private set; }

    public MsiExecutionComparisonForm(
        string? selectedMsiPath = null)
    {
        // 기존 화면 초기화 이후 공통 스타일 적용
        Load += (_, _) => UiAnalysisFormStyle.Apply(this);

        Text = "설치·복구 비교 분석";
        ClientSize = new Size(1080, 780);
        MinimumSize = new Size(850, 650);

        StartPosition = FormStartPosition.CenterParent;
        BackColor = Background;
        ForeColor = Primary;
        Font = new Font("Malgun Gothic", 10);

        // 고정 좌표 대신 레이아웃 패널 사용
        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(16),
            ColumnCount = 1,
            RowCount = 7
        };

        layout.ColumnStyles.Add(
            new ColumnStyle(SizeType.Percent, 100));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 48));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 126));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 36));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 108));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 52));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 36));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Percent, 100));

        Controls.Add(layout);

        var title = new Label
        {
            Text = "INSTALL / REPAIR COMPARISON",
            Font = new Font("Segoe UI", 19, FontStyle.Bold),
            ForeColor = Primary,
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft
        };

        layout.Controls.Add(title, 0, 0);

        // MSI 및 로그 경로 입력
        var paths = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 3,
            RowCount = 3
        };

        paths.ColumnStyles.Add(
            new ColumnStyle(SizeType.Absolute, 110));

        paths.ColumnStyles.Add(
            new ColumnStyle(SizeType.Percent, 100));

        paths.ColumnStyles.Add(
            new ColumnStyle(SizeType.Absolute, 115));

        for (int i = 0; i < 3; i++)
        {
            paths.RowStyles.Add(
                new RowStyle(SizeType.Percent, 100f / 3));
        }

        AddPathRow(
            paths, 0, "MSI 패키지",
            msiBox,
            "MSI 파일 (*.msi)|*.msi");

        AddPathRow(
            paths, 1, "설치 로그",
            installBox,
            "로그 파일 (*.log;*.txt)|*.log;*.txt|모든 파일 (*.*)|*.*");

        AddPathRow(
            paths, 2, "복구 로그",
            repairBox,
            "로그 파일 (*.log;*.txt)|*.log;*.txt|모든 파일 (*.*)|*.*");

        msiBox.Text = selectedMsiPath ?? "";

        layout.Controls.Add(paths, 0, 1);

        sysmonCheck.Text =
            "Sysmon 실행 증거 조회 (선택 사항)";

        sysmonCheck.Dock = DockStyle.Fill;
        sysmonCheck.Checked = false;

        inputControls.Add(sysmonCheck);

        layout.Controls.Add(sysmonCheck, 0, 2);

        // 시간 범위는 현재 컴퓨터의 로컬 시간으로 입력
        var windows = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 3,
            RowCount = 3
        };

        windows.ColumnStyles.Add(
            new ColumnStyle(SizeType.Absolute, 110));

        windows.ColumnStyles.Add(
            new ColumnStyle(SizeType.Percent, 50));

        windows.ColumnStyles.Add(
            new ColumnStyle(SizeType.Percent, 50));

        for (int i = 0; i < 3; i++)
        {
            windows.RowStyles.Add(
                new RowStyle(SizeType.Percent, 100f / 3));
        }

        windows.Controls.Add(
            MakeLabel("조회 범위"), 0, 0);

        windows.Controls.Add(
            MakeLabel("시작 (로컬 시간)"), 1, 0);

        windows.Controls.Add(
            MakeLabel("종료 (로컬 시간)"), 2, 0);

        windows.Controls.Add(
            MakeLabel("설치"), 0, 1);

        windows.Controls.Add(
            MakeLabel("복구"), 0, 2);

        DateTime now = DateTime.Now;

        ConfigurePicker(
            installStart, now.AddHours(-4));

        ConfigurePicker(
            installEnd, now.AddHours(-3));

        ConfigurePicker(
            repairStart, now.AddHours(-2));

        ConfigurePicker(
            repairEnd, now.AddHours(-1));

        windows.Controls.Add(installStart, 1, 1);
        windows.Controls.Add(installEnd, 2, 1);
        windows.Controls.Add(repairStart, 1, 2);
        windows.Controls.Add(repairEnd, 2, 2);

        layout.Controls.Add(windows, 0, 3);

        // 분석 및 보고서 저장 버튼
        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            WrapContents = false
        };

        analyzeButton =
            MakeButton("비교 분석 실행", 180);

        analyzeButton.BackColor =
            Color.FromArgb(37, 99, 235);

        exportButton =
            MakeButton("보고서 저장", 150);

        buttons.Controls.Add(analyzeButton);
        buttons.Controls.Add(exportButton);

        layout.Controls.Add(buttons, 0, 4);

        statusLabel.Text = "분석 대기";
        statusLabel.Dock = DockStyle.Fill;
        statusLabel.TextAlign =
            ContentAlignment.MiddleLeft;

        layout.Controls.Add(statusLabel, 0, 5);

        // 보고서와 동일한 내용을 화면에 표시
        outputBox.Dock = DockStyle.Fill;
        outputBox.Multiline = true;
        outputBox.ReadOnly = true;
        outputBox.ScrollBars = ScrollBars.Both;
        outputBox.WordWrap = false;
        outputBox.BackColor = Surface;
        outputBox.ForeColor = Primary;
        outputBox.Font = new Font("Consolas", 10);

        layout.Controls.Add(outputBox, 0, 6);

        analyzeButton.Click += async (_, _) =>
            await RunAnalysisAsync();

        exportButton.Click += (_, _) =>
            ExportReport();

        sysmonCheck.CheckedChanged += (_, _) =>
        {
            InvalidateResult();
            RefreshControls();
        };

        foreach (var box in new[]
                 { msiBox, installBox, repairBox })
        {
            box.TextChanged += (_, _) =>
                InvalidateResult();
        }

        foreach (var picker in new[]
                 {
                     installStart, installEnd,
                     repairStart, repairEnd
                 })
        {
            picker.ValueChanged += (_, _) =>
                InvalidateResult();
        }

        RefreshControls();
    }

    private static Label MakeLabel(string text)
    {
        return new Label
        {
            Text = text,
            Dock = DockStyle.Fill,
            ForeColor = Primary,
            TextAlign = ContentAlignment.MiddleLeft
        };
    }

    private static Button MakeButton(
        string text,
        int width)
    {
        var button = new Button
        {
            Text = text,
            Width = width,
            Height = 38,
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat
        };

        button.FlatAppearance.BorderSize = 0;

        return button;
    }

    private void AddPathRow(
        TableLayoutPanel panel,
        int row,
        string label,
        TextBox box,
        string filter)
    {
        panel.Controls.Add(
            MakeLabel(label), 0, row);

        box.Dock = DockStyle.Fill;
        box.BackColor = Surface;
        box.ForeColor = Primary;

        panel.Controls.Add(box, 1, row);

        var browse =
            MakeButton("찾아보기", 105);

        browse.Click += (_, _) =>
        {
            using var dialog = new OpenFileDialog
            {
                Filter = filter,
                CheckFileExists = true,
                Multiselect = false,
                RestoreDirectory = true
            };

            if (dialog.ShowDialog(this) ==
                DialogResult.OK)
            {
                box.Text = dialog.FileName;
            }
        };

        panel.Controls.Add(browse, 2, row);

        inputControls.Add(box);
        inputControls.Add(browse);
    }

    private void ConfigurePicker(
        DateTimePicker picker,
        DateTime value)
    {
        picker.Dock = DockStyle.Fill;
        picker.Format = DateTimePickerFormat.Custom;
        picker.CustomFormat = "yyyy-MM-dd HH:mm:ss";
        picker.Value = value;

        inputControls.Add(picker);
    }

    // 시간대가 모호하거나 존재하지 않는 로컬 시간은 제한
    private static DateTimeOffset ToUtc(
        DateTimePicker picker)
    {
        DateTime local = DateTime.SpecifyKind(
            picker.Value,
            DateTimeKind.Unspecified);

        var zone = TimeZoneInfo.Local;

        if (zone.IsInvalidTime(local) ||
            zone.IsAmbiguousTime(local))
        {
            throw new ArgumentException(
                "모호하거나 유효하지 않은 로컬 시간입니다.");
        }

        return new DateTimeOffset(
            local,
            zone.GetUtcOffset(local))
            .ToUniversalTime();
    }

    // 입력 변경 시 이전 결과를 저장하지 못하도록 초기화
    private void InvalidateResult()
    {
        if (busy)
            return;

        LatestResult = null;
        reportSummary = "";
        reportEvidence = "";
        reportLimitations = "";

        outputBox.Clear();

        statusLabel.Text = "분석 대기";
        statusLabel.ForeColor = Primary;

        RefreshControls();
    }

    private void RefreshControls()
    {
        foreach (Control control in inputControls)
        {
            control.Enabled = !busy;
        }

        foreach (var picker in new[]
                 {
                     installStart, installEnd,
                     repairStart, repairEnd
                 })
        {
            picker.Enabled =
                !busy && sysmonCheck.Checked;
        }

        analyzeButton.Enabled = !busy;

        exportButton.Enabled =
            !busy && LatestResult is not null;
    }

    // 백그라운드에서 분석하여 GUI 응답 유지
    private async Task RunAnalysisAsync()
    {
        if (busy)
            return;

        InvalidateResult();

        string msi = msiBox.Text.Trim();
        string install = installBox.Text.Trim();
        string repair = repairBox.Text.Trim();

        if (string.IsNullOrWhiteSpace(msi) ||
            string.IsNullOrWhiteSpace(install) ||
            string.IsNullOrWhiteSpace(repair))
        {
            MessageBox.Show(
                this,
                "MSI 및 설치·복구 로그를 지정해 주세요.");

            return;
        }

        MsiExecutionObservationWindow? first = null;
        MsiExecutionObservationWindow? second = null;

        if (sysmonCheck.Checked)
        {
            try
            {
                first =
                    new MsiExecutionObservationWindow(
                        ToUtc(installStart),
                        ToUtc(installEnd));

                second =
                    new MsiExecutionObservationWindow(
                        ToUtc(repairStart),
                        ToUtc(repairEnd));

                if (!MsiExecutionExtendedAnalyzer
                        .AreWindowsValid(first, second))
                {
                    MessageBox.Show(
                        this,
                        "시간 범위는 각각 24시간 이내이며 서로 겹치지 않아야 합니다.");

                    return;
                }
            }
            catch (ArgumentException ex)
            {
                MessageBox.Show(this, ex.Message);
                return;
            }
        }

        busy = true;

        statusLabel.Text = "비교 분석 중...";
        statusLabel.ForeColor = Color.LightSkyBlue;

        RefreshControls();

        try
        {
            var result = await Task.Run(() =>
                MsiExecutionExtendedAnalyzer.Analyze(
                    msi, install, repair,
                    first, second));

            string summary =
                MsiExecutionComparisonFormatter
                    .FormatSummary(result);

            string evidence =

                MsiExecutionComparisonFormatter

                    .Format(result);


            // 설치 및 복구 Binary 통합 검증 결과 추가

            evidence += Environment.NewLine +

                MsiBinaryRuntimeCompleteResultFormatter.FormatObservation(

                    "INSTALL",

                    result.InstallSysmon?.BinaryRuntimeCompleteEvidence);


            evidence += Environment.NewLine +

                MsiBinaryRuntimeCompleteResultFormatter.FormatObservation(

                    "REPAIR",

                    result.RepairSysmon?.BinaryRuntimeCompleteEvidence);

            string limitations =
                MsiExecutionComparisonFormatter
                    .FormatLimitations(result);

            // 보고서 생성이 완료된 결과만 저장
            reportSummary = summary;
            reportEvidence = evidence;
            reportLimitations = limitations;

            LatestResult = result;

            outputBox.Text =
                summary +
                Environment.NewLine +
                evidence +
                Environment.NewLine +
                "========== ANALYSIS LIMITATIONS ==========" +
                Environment.NewLine +
                limitations;

            statusLabel.Text =
                $"Log: {result.Comparison.Status} | " +
                $"Identity: {result.IdentityStatus}";

            // 제품 식별 충돌은 일반 관측 차이와 구분
            bool conflict =
                result.IdentityStatus ==
                    MsiExecutionIdentityStatus.ProductCodeConflict ||
                result.IdentityStatus ==
                    MsiExecutionIdentityStatus.PackageContentChanged;

            statusLabel.ForeColor = conflict
                ? Color.LightCoral
                : Color.Khaki;
        }
        catch (Exception ex)
        {
            LatestResult = null;

            statusLabel.Text =
                "분석 실패: " + ex.GetType().Name;

            statusLabel.ForeColor = Color.LightCoral;

            outputBox.Clear();
        }
        finally
        {
            busy = false;
            RefreshControls();
        }
    }

    // 기존 보고서 모듈을 사용하되 기존 파일 덮어쓰기 방지
    private void ExportReport()
    {
        if (busy || LatestResult is null)
            return;

        using var dialog = new SaveFileDialog
        {
            Filter =
                "텍스트 보고서 (*.txt)|*.txt|" +
                "HTML 보고서 (*.html)|*.html",

            FileName =
                "MSI_Execution_Comparison_" +
                DateTime.Now.ToString("yyyyMMdd_HHmmss"),

            AddExtension = true,
            OverwritePrompt = true,
            RestoreDirectory = true
        };

        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;

        string destination = dialog.FileName;
        string extension = Path.GetExtension(destination);

        bool html = extension.Equals(
            ".html",
            StringComparison.OrdinalIgnoreCase);

        if (!html &&
            !extension.Equals(
                ".txt",
                StringComparison.OrdinalIgnoreCase))
        {
            MessageBox.Show(
                this,
                "TXT 또는 HTML 형식만 지원합니다.");

            return;
        }

        string? tempPath = null;

        try
        {
            tempPath = Path.GetTempFileName();

            if (html)
            {
                ReportExporter.ExportHtml(
                    tempPath,
                    reportSummary,
                    reportEvidence,
                    reportLimitations);
            }
            else
            {
                ReportExporter.ExportText(
                    tempPath,
                    reportSummary,
                    reportEvidence,
                    reportLimitations);
            }

            using (var source = File.OpenRead(tempPath))
            using (var target = new FileStream(
                destination,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None))
            {
                source.CopyTo(target);
            }

            MessageBox.Show(
                this,
                "비교 분석 보고서 저장 완료");
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                this,
                "보고서 저장 실패: " +
                ex.GetType().Name +
                Environment.NewLine +
                "기존 파일은 덮어쓰지 않습니다.");
        }
        finally
        {
            if (tempPath is not null)
            {
                try
                {
                    File.Delete(tempPath);
                }
                catch
                {
                    MessageBox.Show(
                        this,
                        "임시 보고서 삭제에 실패했습니다.");
                }
            }
        }
    }

    // 분석 도중 창 종료 제한
    protected override void OnFormClosing(
        FormClosingEventArgs e)
    {
        if (busy)
        {
            e.Cancel = true;

            MessageBox.Show(
                this,
                "현재 비교 분석이 진행 중입니다.");

            return;
        }

        base.OnFormClosing(e);
    }
}
