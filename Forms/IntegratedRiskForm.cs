using System.Drawing;
using System.Windows.Forms;

namespace MSIRiskAnalyzer;

// 기존 분석 결과를 조회하고 저장하는 전용 화면
public sealed class IntegratedRiskForm : Form
{
    private static readonly Color Background =
        Color.FromArgb(11, 18, 32);

    private static readonly Color Surface =
        Color.FromArgb(23, 35, 56);

    private static readonly Color TextPrimary =
        Color.FromArgb(248, 250, 252);

    private readonly string summary;
    private readonly string detail;
    private readonly string limitations;

    public IntegratedRiskForm(
        IntegratedRiskAnalysisResult result)
    {
        // 기존 화면 초기화 이후 공통 스타일 적용
        Load += (_, _) => UiAnalysisFormStyle.Apply(this);

        ArgumentNullException.ThrowIfNull(result);

        // 동일 분석 결과를 화면과 보고서에서 재사용
        summary = IntegratedRiskFormatter.FormatSummary(result);
        detail = IntegratedRiskFormatter.Format(result);
        limitations = IntegratedRiskFormatter.FormatLimitations(result);

        Text = "통합 위험 판정 - Integrated Risk Analysis";
        ClientSize = new Size(1120, 800);
        MinimumSize = new Size(900, 650);
        StartPosition = FormStartPosition.CenterParent;

        BackColor = Background;
        ForeColor = TextPrimary;
        Font = new Font("Malgun Gothic", 10);

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 4,
            Padding = new Padding(18),
            BackColor = Background
        };

        layout.ColumnStyles.Add(
            new ColumnStyle(SizeType.Percent, 100));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 105));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 165));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Percent, 100));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 55));

        Controls.Add(layout);

        // MSI 전체 위험 판정 요약
        var header = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false,
            BackColor = Surface,
            Padding = new Padding(12)
        };

        var title = new Label
        {
            Text = "INTEGRATED MSI RISK ANALYSIS",
            AutoSize = true,
            Font = new Font("Segoe UI", 12, FontStyle.Bold),
            ForeColor = TextPrimary
        };

        var riskLabel = new Label
        {
            Text = result.Risk.ToString(),
            AutoSize = true,
            Font = new Font("Segoe UI", 20, FontStyle.Bold),
            ForeColor = RiskColor(result.Risk)
        };

        var statusLabel = new Label
        {
            Text =
                $"Status: {result.Status}  |  " +
                $"Evidence: {result.EvidenceLevel}  |  " +
                $"Rule: {result.AppliedRuleId}",
            AutoSize = true,
            ForeColor = Color.FromArgb(148, 163, 184)
        };

        header.Controls.Add(title);
        header.Controls.Add(riskLabel);
        header.Controls.Add(statusLabel);

        layout.Controls.Add(header, 0, 0);

        // 개별 CustomAction 위험 상태 목록
        var grid = new DataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,
            RowHeadersVisible = false,
            MultiSelect = false,
            SelectionMode =
                DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode =
                DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = Surface,
            BorderStyle = BorderStyle.None,
            EnableHeadersVisualStyles = false
        };

        grid.ColumnHeadersDefaultCellStyle.BackColor =
            Color.FromArgb(51, 65, 85);

        grid.ColumnHeadersDefaultCellStyle.ForeColor =
            TextPrimary;

        grid.DefaultCellStyle.BackColor = Surface;
        grid.DefaultCellStyle.ForeColor = TextPrimary;

        grid.Columns.Add("Action", "CustomAction");
        grid.Columns.Add("Legacy", "Legacy Risk");
        grid.Columns.Add("Risk", "Integrated Risk");
        grid.Columns.Add("Rule", "Rule ID");
        grid.Columns.Add("Status", "Analysis Status");
        grid.Columns.Add("Execution", "Execution Evidence");

        foreach (var action in result.Actions)
        {
            int index = grid.Rows.Add(
                action.ActionName,
                action.LegacyRisk.ToString(),
                action.Risk.ToString(),
                action.AppliedRuleId,
                action.AnalysisStatus.ToString(),
                action.ExecutionStatus.ToString());

            grid.Rows[index].Cells["Risk"].Style.ForeColor =
                RiskColor(action.Risk);
        }

        layout.Controls.Add(grid, 0, 1);

        // 요약 및 전체 상세 증거 조회
        var tabs = new TabControl
        {
            Dock = DockStyle.Fill
        };

        AddTextTab(tabs, "분석 요약", summary);
        AddTextTab(tabs, "전체 상세 분석", detail);
        AddTextTab(tabs, "분석 제한 사항", limitations);

        layout.Controls.Add(tabs, 0, 2);

        // 보고서 저장 버튼
        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.RightToLeft,
            WrapContents = false,
            Padding = new Padding(0, 8, 0, 0)
        };

        var closeButton = MakeButton("닫기");
        closeButton.Click += (_, _) => Close();

        var htmlButton = MakeButton("HTML 저장");
        htmlButton.Click += (_, _) => SaveReport(true);

        var textButton = MakeButton("TXT 저장");
        textButton.Click += (_, _) => SaveReport(false);

        buttons.Controls.Add(closeButton);
        buttons.Controls.Add(htmlButton);
        buttons.Controls.Add(textButton);

        layout.Controls.Add(buttons, 0, 3);
    }

    private static void AddTextTab(
        TabControl tabs,
        string title,
        string content)
    {
        var page = new TabPage(title);

        var box = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            WordWrap = false,
            ScrollBars = ScrollBars.Both,
            BackColor = Background,
            ForeColor = TextPrimary,
            Font = new Font("Consolas", 10),
            Text = content
        };

        page.Controls.Add(box);
        tabs.TabPages.Add(page);
    }

    private static Button MakeButton(string text)
    {
        return new Button
        {
            Text = text,
            Width = 140,
            Height = 36,
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = TextPrimary
        };
    }

    private static Color RiskColor(
        IntegratedRiskStatus risk)
    {
        return risk switch
        {
            IntegratedRiskStatus.SupportedRisk =>
                Color.FromArgb(248, 113, 113),

            IntegratedRiskStatus.PotentialRisk =>
                Color.FromArgb(251, 146, 60),

            IntegratedRiskStatus.ReviewRequired =>
                Color.FromArgb(251, 191, 36),

            _ => Color.FromArgb(148, 163, 184)
        };
    }

    private void SaveReport(bool html)
    {
        string extension = html ? ".html" : ".txt";

        using var dialog = new SaveFileDialog
        {
            Title = "통합 위험 판정 보고서 저장",

            Filter = html
                ? "HTML 보고서 (*.html)|*.html"
                : "텍스트 보고서 (*.txt)|*.txt",

            FileName =
                $"IntegratedRisk_{DateTime.Now:yyyyMMdd_HHmmss}" +
                extension,

            DefaultExt = extension.TrimStart('.'),
            AddExtension = true,
            OverwritePrompt = true
        };

        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;

        string? tempPath = null;

        try
        {
            if (!string.Equals(
                    Path.GetExtension(dialog.FileName),
                    extension,
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    "보고서 파일 확장자가 올바르지 않습니다.");
            }

            // 임시 보고서를 생성한 뒤 기존 파일을 덮어쓰지 않고 저장
            tempPath = Path.GetTempFileName();

            if (html)
            {
                ReportExporter.ExportHtml(
                    tempPath, summary, detail, limitations);
            }
            else
            {
                ReportExporter.ExportText(
                    tempPath, summary, detail, limitations);
            }

            using (var input = new FileStream(
                tempPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read))
            using (var output = new FileStream(
                dialog.FileName,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None))
            {
                input.CopyTo(output);
            }

            MessageBox.Show(
                this,
                "보고서 저장 완료",
                "통합 위험 판정",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                this,
                "보고서 저장 실패: " + ex.Message,
                "저장 오류",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }
        finally
        {
            if (tempPath != null)
            {
                try
                {
                    File.Delete(tempPath);
                }
                catch
                {
                    // 임시 파일 정리 실패는 분석 결과를 변경하지 않음
                }
            }
        }
    }
}
