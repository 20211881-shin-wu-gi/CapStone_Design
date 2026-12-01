using System;
using System.Drawing;
using System.IO;
using System.Text;
using System.Windows.Forms;

namespace MSIRiskAnalyzer;

public sealed class MsiLogForm : Form
{
    private static readonly Color Background = Color.FromArgb(11, 18, 32);
    private static readonly Color Surface = Color.FromArgb(23, 35, 56);
    private static readonly Color Primary = Color.FromArgb(248, 250, 252);
    private static readonly Color Muted = Color.FromArgb(148, 163, 184);
    private static readonly Color Warning = Color.FromArgb(251, 191, 36);

    private readonly Label fileLabel;
    private readonly Label productPathLabel;
    private readonly string selectedMsiPath;
    private readonly Label resultValue;
    private readonly Label exitCodeValue;
    private readonly Label evidenceCountValue;
    private readonly TextBox evidenceBox;
    private readonly ComboBox categoryBox;
    private MsiLogResult? currentResult;

    public MsiLogForm(string selectedMsiPath = "")
    {
        // 기존 화면 초기화 이후 공통 스타일 적용
        Load += (_, _) => UiAnalysisFormStyle.Apply(this);

        this.selectedMsiPath = selectedMsiPath;
        Text = "MSI Installation Log Analyzer";
        ClientSize = new Size(1100, 720);
        MinimumSize = new Size(900, 600);
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Background;
        ForeColor = Primary;
        Font = new Font("Malgun Gothic", 10);

        var title = new Label
        {
            Text = "MSI Installation / Repair Logs",
            Font = new Font("Segoe UI", 21, FontStyle.Bold),
            ForeColor = Primary,
            Location = new Point(30, 25),
            AutoSize = true
        };

        var subtitle = new Label
        {
            Text = "Windows Installer 실행 결과 및 오류 기록 분석",
            ForeColor = Muted,
            Location = new Point(33, 77),
            AutoSize = true
        };

        var selectButton = new Button
        {
            Text = "MSI 로그 파일 선택",
            Location = new Point(850, 35),
            Size = new Size(210, 45),
            Anchor = AnchorStyles.Top | AnchorStyles.Right,
            BackColor = Color.FromArgb(37, 99, 235),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Cursor = Cursors.Hand
        };

        selectButton.FlatAppearance.BorderSize = 0;
        selectButton.Click += (_, _) => SelectLog();

        var filePanel = CreatePanel(30, 125, 1030, 85);
        AddLabel(filePanel, "분석 대상 로그", 20, 12, 10, Muted);

        fileLabel = AddLabel(
            filePanel, "선택된 로그 파일 없음",
            20, 35, 11, Primary, true);

        productPathLabel = AddLabel(
            filePanel, "설치 대상 MSI: 확인 전",
            20, 63, 9, Muted);

        var resultPanel = CreatePanel(30, 230, 325, 120);
        var exitPanel = CreatePanel(370, 230, 325, 120);
        var evidencePanel = CreatePanel(710, 230, 350, 120);

        resultValue = CreateStatus(resultPanel, "작업 결과");
        exitCodeValue = CreateStatus(exitPanel, "종료 코드");
        evidenceCountValue = CreateStatus(evidencePanel, "주요 로그 기록");

        var detailPanel = CreatePanel(30, 375, 1030, 300);
        AddLabel(detailPanel, "로그 유형별 분석 기록", 20, 15, 12, Primary, true);

        categoryBox = new ComboBox
        {
            Location = new Point(770, 12),
            Size = new Size(240, 32),
            DropDownStyle = ComboBoxStyle.DropDownList,
            BackColor = Color.FromArgb(30, 41, 59),
            ForeColor = Primary,
            Font = new Font("Malgun Gothic", 10)
        };

        categoryBox.Items.AddRange(new object[]
        {
            "전체 기록",
            "실행 작업",
            "오류 기록",
            "CustomAction"
        });

        categoryBox.SelectedIndex = 0;
        categoryBox.SelectedIndexChanged += (_, _) => ShowCategory();
        detailPanel.Controls.Add(categoryBox);

        evidenceBox = new TextBox
        {
            Location = new Point(20, 55),
            Size = new Size(990, 225),
            Anchor = AnchorStyles.Top | AnchorStyles.Bottom |
                     AnchorStyles.Left | AnchorStyles.Right,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Both,
            WordWrap = false,
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Primary,
            BorderStyle = BorderStyle.None,
            Font = new Font("Consolas", 10)
        };

        detailPanel.Controls.Add(evidenceBox);

        Controls.Add(title);
        Controls.Add(subtitle);
        Controls.Add(selectButton);
    }

    private Panel CreatePanel(int x, int y, int width, int height)
    {
        var panel = new Panel
        {
            Location = new Point(x, y),
            Size = new Size(width, height),
            BackColor = Surface,
            Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
        };

        Controls.Add(panel);
        return panel;
    }

    private static Label AddLabel(
        Control parent, string text, int x, int y,
        float fontSize, Color color, bool bold = false)
    {
        var label = new Label
        {
            Text = text,
            Location = new Point(x, y),
            AutoSize = true,
            ForeColor = color,
            Font = new Font(
                "Malgun Gothic",
                fontSize,
                bold ? FontStyle.Bold : FontStyle.Regular)
        };

        parent.Controls.Add(label);
        return label;
    }

    private Label CreateStatus(Panel panel, string heading)
    {
        AddLabel(panel, heading, 20, 15, 10, Muted);
        return AddLabel(panel, "분석 전", 20, 55, 19, Primary, true);
    }

    private void ShowCategory()
    {
        if (currentResult == null)
            return;

        var category = categoryBox.SelectedItem?.ToString();

        var lines = category switch
        {
            "실행 작업" => currentResult.Actions,
            "오류 기록" => currentResult.Errors,
            "CustomAction" => currentResult.CustomActions,
            _ => currentResult.Evidence
        };

        var output = new StringBuilder();

        output.AppendLine($"Category: {category}");
        output.AppendLine($"Matched Records: {lines.Count}");
        output.AppendLine(new string('=', 60));
        output.AppendLine();

        if (lines.Count == 0)
        {
            output.AppendLine("해당 유형의 기록이 없습니다.");
        }
        else
        {
            foreach (string line in lines)
            {
                output.AppendLine(line);
                output.AppendLine();
            }
        }

        evidenceBox.Text = output.ToString();
    }
    private void SelectLog()
    {
        using var dialog = new OpenFileDialog
        {
            Filter = "MSI 로그 (*.log;*.txt)|*.log;*.txt|모든 파일 (*.*)|*.*",
            Title = "분석할 MSI 설치·복구 로그 선택"
        };

        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;

        fileLabel.Text = Path.GetFileName(dialog.FileName);

        try
        {
            MsiLogResult result = MsiLogAnalyzer.Analyze(dialog.FileName);
            currentResult = result;

            productPathLabel.Text =
                string.IsNullOrWhiteSpace(result.ProductPath)
                    ? "설치 대상 MSI: 로그에서 확인되지 않음"
                    : "설치 대상 MSI: " +
                      Path.GetFileName(result.ProductPath);

            if (!string.IsNullOrWhiteSpace(selectedMsiPath))
            {
                bool matched =
                    !string.IsNullOrWhiteSpace(result.ProductPath) &&
                    string.Equals(
                        Path.GetFullPath(selectedMsiPath),
                        Path.GetFullPath(result.ProductPath),
                        StringComparison.OrdinalIgnoreCase);

                productPathLabel.Text += matched
                    ? "  |  대상 경로 일치"
                    : "  |  분석 대상 불일치";

                productPathLabel.ForeColor = matched
                    ? Color.FromArgb(74, 222, 128)
                    : Warning;
            }
            // MSI 파일의 ProductCode를 이용한 추가 식별
            if (!string.IsNullOrWhiteSpace(selectedMsiPath) &&
                !string.IsNullOrWhiteSpace(result.ProductPath))
            {
                try
                {
                    if (File.Exists(selectedMsiPath) &&
                        File.Exists(result.ProductPath))
                    {
                        string selectedCode =
                            MsiIdentityReader.GetProductCode(selectedMsiPath);

                        string logCode =
                            MsiIdentityReader.GetProductCode(result.ProductPath);

                        bool codeMatched =
                            !string.IsNullOrWhiteSpace(selectedCode) &&
                            !string.IsNullOrWhiteSpace(logCode) &&
                            string.Equals(
                                selectedCode,
                                logCode,
                                StringComparison.OrdinalIgnoreCase);

                        productPathLabel.Text += codeMatched
                            ? "  |  ProductCode 일치"
                            : "  |  ProductCode 불일치";

                        productPathLabel.ForeColor = codeMatched
                            ? Color.FromArgb(74, 222, 128)
                            : Warning;
                    }
                    else
                    {
                        productPathLabel.Text +=
                            "  |  ProductCode 확인 불가 (MSI 파일 없음)";
                    }
                }
                catch (Exception ex)
                {
                    productPathLabel.Text +=
                        "  |  ProductCode 조회 실패";

                    evidenceBox.Text =
                        "ProductCode 조회 오류: " + ex.Message;
                }
            }
            resultValue.Text = result.Result.StartsWith(
                "BLOCKED (", StringComparison.OrdinalIgnoreCase)
                ? "BLOCKED"
                : result.Result;

            // 차단 사유는 결과 카드 안에 작은 글씨로 별도 표시
            var blockedReason = resultValue.Parent!.Controls
                .OfType<Label>()
                .FirstOrDefault(x => x.Name == "BlockedReasonLabel");

            if (blockedReason == null)
            {
                blockedReason = new Label
                {
                    Name = "BlockedReasonLabel",
                    Location = new Point(25, 92),
                    Size = new Size(275, 22),
                    Font = new Font("Segoe UI", 9),
                    ForeColor = Color.FromArgb(148, 163, 184)
                };
                resultValue.Parent.Controls.Add(blockedReason);
            }

            blockedReason.Text = result.Result.StartsWith(
                "BLOCKED (", StringComparison.OrdinalIgnoreCase)
                ? "ELEVATION REQUIRED"
                : "";
            resultValue.ForeColor = result.ExitCode == 0
                ? Color.FromArgb(74, 222, 128)
                : Warning;

            exitCodeValue.Text = result.ExitCode?.ToString() ?? "UNKNOWN";
            evidenceCountValue.Text = result.Evidence.Count.ToString();

            var output = new StringBuilder();

            output.AppendLine($"File: {result.FilePath}");
            output.AppendLine($"Result: {result.Result}");
            output.AppendLine($"Exit Code: {result.ExitCode?.ToString() ?? "UNKNOWN"}");
            output.AppendLine();
            output.AppendLine("========== EVIDENCE ==========");
            output.AppendLine();

            if (result.Evidence.Count == 0)
            {
                output.AppendLine("현재 탐지 규칙에 해당하는 로그 기록이 없습니다.");
            }
            else
            {
                foreach (string line in result.Evidence)
                {
                    output.AppendLine(line);
                    output.AppendLine();
                }
            }

            evidenceBox.Text = output.ToString();
            ShowCategory();
        }
        catch (Exception ex)
        {
            resultValue.Text = "ERROR";
            exitCodeValue.Text = "UNKNOWN";
            evidenceCountValue.Text = "0";
            evidenceBox.Text = ex.Message;
        }
    }
}
