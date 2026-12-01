using System.Drawing;
using System.Text;
using System.Windows.Forms;

namespace MSIRiskAnalyzer;

public sealed class SysmonForm : Form
{
    private static readonly Color Background =
        Color.FromArgb(11, 18, 32);

    private static readonly Color Surface =
        Color.FromArgb(23, 35, 56);

    private static readonly Color Primary =
        Color.FromArgb(248, 250, 252);

    private static readonly Color Muted =
        Color.FromArgb(148, 163, 184);

    private readonly DateTimePicker startPicker = new();
    private readonly DateTimePicker endPicker = new();
    private readonly NumericUpDown maxEvents = new();

    private readonly TextBox eventIds = new();
    private readonly TextBox processNames = new();
    private readonly TextBox userFilter = new();
    private readonly TextBox pathFilter = new();

    private readonly CheckBox systemOnly = new();
    private readonly CheckBox msiOnly = new();

    private readonly Button collectButton = new();
    private readonly Button exportButton = new();

    private readonly Label statusLabel = new();
    private readonly TextBox summaryBox = new();
    private readonly TextBox detailBox = new();
    private readonly DataGridView eventGrid = new();

    private SysmonAnalysisResult? currentAnalysis;

    private List<SysmonAnalyzedEvent> currentEvents = new();

    private string currentFilterSummary = "";

    private bool collecting;

    public SysmonForm()
    {
        // 기존 화면 초기화 이후 공통 스타일 적용
        Load += (_, _) => UiAnalysisFormStyle.Apply(this);

        Text = "Sysmon Event Analyzer";
        Size = new Size(1200, 850);
        MinimumSize = new Size(850, 650);
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Background;
        ForeColor = Primary;
        Font = new Font("Malgun Gothic", 10);

        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(15),
            ColumnCount = 1,
            RowCount = 5
        };

        root.ColumnStyles.Add(
            new ColumnStyle(SizeType.Percent, 100));

        root.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 48));

        root.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 190));

        root.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 35));

        root.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 120));

        root.RowStyles.Add(
            new RowStyle(SizeType.Percent, 100));

        var title = new Label
        {
            Text = "Sysmon Event Analyzer",
            Font = new Font("Segoe UI", 22, FontStyle.Bold),
            ForeColor = Primary,
            Dock = DockStyle.Fill
        };

        root.Controls.Add(title, 0, 0);
        root.Controls.Add(CreateOptionsPanel(), 0, 1);

        statusLabel.Text = "조회 전";
        statusLabel.Dock = DockStyle.Fill;
        statusLabel.ForeColor = Muted;
        statusLabel.AutoEllipsis = true;

        root.Controls.Add(statusLabel, 0, 2);

        ConfigureTextBox(summaryBox);
        ConfigureTextBox(detailBox);

        root.Controls.Add(summaryBox, 0, 3);

        var split = new SplitContainer
        {
            Dock = DockStyle.Fill,
            Orientation = Orientation.Horizontal,
            BackColor = Background
        };

        ConfigureGrid();

        split.Panel1.Controls.Add(eventGrid);
        split.Panel2.Controls.Add(detailBox);

        root.Controls.Add(split, 0, 4);

        Controls.Add(root);

        // 수집 중 창 종료로 인한 결과 갱신 오류 방지
        FormClosing += (_, e) =>
        {
            if (collecting)
                e.Cancel = true;
        };

        // 사용자가 수집 범위를 확인한 후 직접 조회
        summaryBox.Text =
            "조회 조건을 설정하고 이벤트 수집 및 분석 버튼을 누르세요.";
    }

    private Control CreateOptionsPanel()
    {
        var panel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            BackColor = Surface,
            Padding = new Padding(8),
            ColumnCount = 4,
            RowCount = 5
        };

        panel.ColumnStyles.Add(
            new ColumnStyle(SizeType.Absolute, 125));

        panel.ColumnStyles.Add(
            new ColumnStyle(SizeType.Percent, 50));

        panel.ColumnStyles.Add(
            new ColumnStyle(SizeType.Absolute, 125));

        panel.ColumnStyles.Add(
            new ColumnStyle(SizeType.Percent, 50));

        for (int i = 0; i < 5; i++)
        {
            panel.RowStyles.Add(
                new RowStyle(SizeType.Percent, 20));
        }

        DateTime now = DateTime.Now;

        ConfigurePicker(startPicker, now.AddHours(-24));
        ConfigurePicker(endPicker, now);

        maxEvents.Minimum = 1;
        maxEvents.Maximum = 20000;
        maxEvents.Value = 5000;
        maxEvents.Increment = 500;
        maxEvents.Dock = DockStyle.Fill;

        eventIds.Text = "1,5,7,11,12,13,14,23,26";

        processNames.PlaceholderText =
            "예: msiexec.exe,powershell.exe";

        userFilter.PlaceholderText =
            "사용자명 부분 일치";

        pathFilter.PlaceholderText =
            "파일 또는 레지스트리 경로 부분 일치";

        AddOption(panel, "시작 시각 (Local)", startPicker, 0, 0);
        AddOption(panel, "종료 시각 (Local)", endPicker, 2, 0);
        AddOption(panel, "Event ID", eventIds, 0, 1);
        AddOption(panel, "최대 수집 건수", maxEvents, 2, 1);
        AddOption(panel, "프로세스명", processNames, 0, 2);
        AddOption(panel, "사용자 필터", userFilter, 2, 2);
        AddOption(panel, "경로 필터", pathFilter, 0, 3);

        var checks = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            WrapContents = false
        };

        systemOnly.Text = "SYSTEM Only";
        systemOnly.AutoSize = true;

        msiOnly.Text = "MSI Related Only";
        msiOnly.AutoSize = true;
        msiOnly.Checked = true;

        checks.Controls.Add(systemOnly);
        checks.Controls.Add(msiOnly);

        panel.Controls.Add(checks, 2, 3);
        panel.SetColumnSpan(checks, 2);

        ConfigureButton(
            collectButton,
            "이벤트 수집 및 분석",
            Color.FromArgb(37, 99, 235));

        ConfigureButton(
            exportButton,
            "보고서 저장",
            Color.FromArgb(51, 65, 85));

        exportButton.Enabled = false;

        collectButton.Click += async (_, _) =>
            await CollectAsync();

        exportButton.Click += (_, _) =>
            ExportReport();

        panel.Controls.Add(collectButton, 0, 4);
        panel.SetColumnSpan(collectButton, 2);

        panel.Controls.Add(exportButton, 2, 4);
        panel.SetColumnSpan(exportButton, 2);

        return panel;
    }

    private static void ConfigurePicker(
        DateTimePicker picker, DateTime value)
    {
        picker.Format = DateTimePickerFormat.Custom;
        picker.CustomFormat = "yyyy-MM-dd HH:mm:ss";
        picker.Value = value;
        picker.Dock = DockStyle.Fill;
    }

    private static void AddOption(
        TableLayoutPanel panel,
        string label,
        Control control,
        int column,
        int row)
    {
        var text = new Label
        {
            Text = label,
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft,
            ForeColor = Primary
        };

        control.Dock = DockStyle.Fill;

        panel.Controls.Add(text, column, row);
        panel.Controls.Add(control, column + 1, row);
    }

    private static void ConfigureButton(
        Button button,
        string text,
        Color color)
    {
        button.Text = text;
        button.Dock = DockStyle.Fill;
        button.BackColor = color;
        button.ForeColor = Color.White;
        button.FlatStyle = FlatStyle.Flat;
        button.FlatAppearance.BorderSize = 0;
    }

    private static void ConfigureTextBox(TextBox box)
    {
        box.Dock = DockStyle.Fill;
        box.Multiline = true;
        box.ReadOnly = true;
        box.WordWrap = false;
        box.ScrollBars = ScrollBars.Both;
        box.BackColor = Surface;
        box.ForeColor = Primary;
        box.Font = new Font("Consolas", 10);
    }

    private void ConfigureGrid()
    {
        eventGrid.Dock = DockStyle.Fill;
        eventGrid.BackgroundColor = Surface;
        eventGrid.ReadOnly = true;
        eventGrid.AllowUserToAddRows = false;
        eventGrid.AllowUserToDeleteRows = false;
        eventGrid.RowHeadersVisible = false;
        eventGrid.MultiSelect = false;

        eventGrid.SelectionMode =
            DataGridViewSelectionMode.FullRowSelect;

        eventGrid.AutoSizeColumnsMode =
            DataGridViewAutoSizeColumnsMode.Fill;

        eventGrid.EnableHeadersVisualStyles = false;

        eventGrid.ColumnHeadersDefaultCellStyle.BackColor =
            Color.FromArgb(30, 41, 59);

        eventGrid.ColumnHeadersDefaultCellStyle.ForeColor =
            Primary;

        eventGrid.DefaultCellStyle.BackColor = Surface;
        eventGrid.DefaultCellStyle.ForeColor = Primary;

        eventGrid.Columns.Add("Time", "시각 (Local)");
        eventGrid.Columns.Add("Id", "ID");
        eventGrid.Columns.Add("Process", "프로세스");
        eventGrid.Columns.Add("User", "실행 계정");
        eventGrid.Columns.Add("Category", "유형");
        eventGrid.Columns.Add("Integrity", "Integrity");
        eventGrid.Columns.Add("Msi", "MSI 후보");

        eventGrid.SelectionChanged += (_, _) =>
        {
            if (eventGrid.CurrentRow?.Tag
                is SysmonAnalyzedEvent item)
            {
                detailBox.Text =
                    SysmonResultFormatter.FormatEvent(item);
            }
            else
            {
                detailBox.Clear();
            }
        };
    }

    private async Task CollectAsync()
    {
        if (collecting)
            return;

        // 이전 조회 결과가 새 보고서에 포함되지 않도록 초기화
        currentAnalysis = null;
        currentEvents.Clear();
        currentFilterSummary = "";

        exportButton.Enabled = false;
        eventGrid.Rows.Clear();
        detailBox.Clear();
        summaryBox.Clear();

        collecting = true;
        collectButton.Enabled = false;

        statusLabel.Text = "Sysmon 이벤트 수집 중...";

        try
        {
            DateTime start = DateTime.SpecifyKind(
                startPicker.Value, DateTimeKind.Unspecified);

            DateTime end = DateTime.SpecifyKind(
                endPicker.Value, DateTimeKind.Unspecified);

            var zone = TimeZoneInfo.Local;

            // 모호하거나 존재하지 않는 현지 시각은 조회하지 않음
            if (zone.IsInvalidTime(start) ||
                zone.IsInvalidTime(end) ||
                zone.IsAmbiguousTime(start) ||
                zone.IsAmbiguousTime(end))
            {
                throw new ArgumentException(
                    "시작 또는 종료 시각이 모호하거나 올바르지 않습니다.");
            }

            var options = new SysmonCollectionOptions
            {
                StartTimeUtc = new DateTimeOffset(
                    start, zone.GetUtcOffset(start)).ToUniversalTime(),

                EndTimeUtc = new DateTimeOffset(
                    end, zone.GetUtcOffset(end)).ToUniversalTime(),

                MaxEvents = (int)maxEvents.Value
            };

            options.EventIds.Clear();

            foreach (string token in SplitValues(eventIds.Text))
            {
                if (!int.TryParse(token, out int id))
                    throw new ArgumentException("Event ID 입력 오류");

                options.EventIds.Add(id);
            }

            var filter = new SysmonEventFilterOptions
            {
                UserContains = userFilter.Text.Trim(),
                PathContains = pathFilter.Text.Trim(),
                SystemOnly = systemOnly.Checked,
                MsiRelatedOnly = msiOnly.Checked
            };

            filter.ProcessNames.AddRange(
                SplitValues(processNames.Text));

            // 실제 수집 당시의 필터 설정을 별도로 보존
            currentFilterSummary =
                "[FILTER SETTINGS]" + Environment.NewLine +
                $"Processes: {string.Join(", ", filter.ProcessNames)}" +
                Environment.NewLine +
                $"User Contains: {filter.UserContains}" +
                Environment.NewLine +
                $"Path Contains: {filter.PathContains}" +
                Environment.NewLine +
                $"SYSTEM Only: {filter.SystemOnly}" +
                Environment.NewLine +
                $"MSI Related Only: {filter.MsiRelatedOnly}";

            // 로그 수집과 분석은 UI 스레드 외부에서 수행
            var result = await Task.Run(() =>
            {
                var collection =
                    SysmonEventCollector.Collect(options);

                var analysis =
                    SysmonStructuredAnalyzer.Analyze(collection);

                var filtered =
                    SysmonEventFilter.Apply(
                        analysis.Events, filter);

                return (analysis, filtered);
            });

            currentAnalysis = result.analysis;
            currentEvents = result.filtered;

            var collectionResult = currentAnalysis.Collection!;

            eventGrid.SuspendLayout();

            try
            {
                foreach (var item in currentEvents)
                {
                    var data = item.Event;

                    int row = eventGrid.Rows.Add(
                        data.TimestampUtc?.ToLocalTime()
                            .ToString("yyyy-MM-dd HH:mm:ss") ?? "-",

                        data.EventId,

                        SysmonResultFormatter.Safe(
                            SysmonEventClassifier.GetProcessName(
                                data.Image)),

                        SysmonResultFormatter.Safe(data.User),

                        item.Category.ToString(),

                        SysmonResultFormatter.Safe(
                            data.IntegrityLevel),

                        item.IsMsiProcessCandidate ||
                        item.IsMsiDescendantCandidate
                            ? "YES" : "NO");

                    eventGrid.Rows[row].Tag = item;
                }
            }
            finally
            {
                eventGrid.ResumeLayout();
            }

            statusLabel.Text =
                $"Status: {collectionResult.Status} | " +
                $"Collected: {currentAnalysis.TotalEventCount} | " +
                $"Matched: {currentEvents.Count}";

            summaryBox.Text =
                SysmonResultFormatter.FormatSummary(
                    currentAnalysis, currentEvents) +
                Environment.NewLine +
                currentFilterSummary;

            if (eventGrid.Rows.Count > 0)
            {
                eventGrid.CurrentCell =
                    eventGrid.Rows[0].Cells[0];

                detailBox.Text =
                    SysmonResultFormatter.FormatEvent(
                        currentEvents[0]);
            }
            else
            {
                detailBox.Text =
                    collectionResult.Reason +
                    Environment.NewLine +
                    SysmonResultFormatter.FormatLimitations(
                        currentAnalysis);
            }

            // 수집 실패나 접근 제한도 상태 보고서로 저장 가능
            exportButton.Enabled = true;
        }
        catch (Exception ex)
        {
            currentAnalysis = null;
            currentEvents.Clear();
            currentFilterSummary = "";
            eventGrid.Rows.Clear();

            statusLabel.Text = "조회 실패";

            detailBox.Text =
                ex is ArgumentException
                    ? ex.Message
                    : "처리 오류: " + ex.GetType().Name;

            exportButton.Enabled = false;
        }
        finally
        {
            collecting = false;
            collectButton.Enabled = true;
        }
    }

    private static string[] SplitValues(string value)
    {
        return value.Split(
            new[] { ',', ';' },
            StringSplitOptions.RemoveEmptyEntries |
            StringSplitOptions.TrimEntries);
    }

    private void ExportReport()
    {
        if (currentAnalysis == null || collecting)
            return;

        using var dialog = new SaveFileDialog
        {
            Title = "Sysmon 분석 보고서 저장",
            Filter = "TXT 보고서 (*.txt)|*.txt|" +
                     "HTML 보고서 (*.html)|*.html",
            FileName =
                $"Sysmon_Report_{DateTime.Now:yyyyMMdd_HHmmss}",
            AddExtension = true,
            OverwritePrompt = true
        };

        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;

        try
        {
            string summary =
                SysmonResultFormatter.FormatSummary(
                    currentAnalysis, currentEvents) +
                Environment.NewLine +
                SysmonResultFormatter.Safe(
                    currentFilterSummary)
                    .Replace("\\u000D\\u000A", Environment.NewLine)
                    .Replace("\\u000A", Environment.NewLine);

            string evidence =
                SysmonResultFormatter.FormatEvidence(
                    currentEvents);

            string limitations =
                SysmonResultFormatter.FormatLimitations(
                    currentAnalysis);

            // 기존 HTML 인코딩 및 TXT 저장 모듈 재사용
            if (dialog.FilterIndex == 2)
            {
                ReportExporter.ExportHtml(
                    dialog.FileName,
                    summary,
                    evidence,
                    limitations);
            }
            else
            {
                ReportExporter.ExportText(
                    dialog.FileName,
                    summary,
                    evidence,
                    limitations);
            }

            MessageBox.Show(
                this,
                "Sysmon 분석 보고서를 저장했습니다.",
                "보고서 저장",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                this,
                "보고서 저장 실패: " + ex.GetType().Name,
                "오류",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }
    }
}
