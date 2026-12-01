using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace MSIRiskAnalyzer;

// 독립적인 다중 MSI 비교 분석 창
public sealed class MsiMultiAnalysisForm : Form
{
    private static readonly Color Background =
        Color.FromArgb(241, 245, 249);

    private static readonly Color Primary =
        Color.FromArgb(37, 99, 235);

    private static readonly Color Dark =
        Color.FromArgb(15, 23, 42);

    private readonly ListBox packageList = new();
    private readonly ComboBox modeBox = new();
    private readonly CheckBox aclBox = new();

    private readonly Button addButton;
    private readonly Button removeButton;
    private readonly Button resetButton;
    private readonly Button analyzeButton;
    private readonly Button cancelButton;
    private readonly Button txtButton;
    private readonly Button htmlButton;

    private readonly Label statusLabel = new();
    private readonly Label countLabel = new();
    private readonly TextBox resultBox = new();

    private CancellationTokenSource? cancellation;
    private bool busy;

    // 현재 입력과 연결된 마지막 분석 결과
    public MsiMultiAnalysisResult? LatestResult
        { get; private set; }

    private string reportSummary = "";
    private string reportEvidence = "";
    private string reportLimitations = "";

    public MsiMultiAnalysisForm(
        string? initialMsiPath = null)
    {
        // 기존 화면 초기화 이후 공통 스타일 적용
        Load += (_, _) => UiAnalysisFormStyle.Apply(this);

        Text = "다중 MSI 비교 분석";
        ClientSize = new Size(1100, 800);
        MinimumSize = new Size(900, 680);
        StartPosition = FormStartPosition.CenterParent;

        BackColor = Background;
        ForeColor = Dark;
        Font = new Font("Malgun Gothic", 10);

        // 창 크기에 따라 결과 영역이 확장되는 레이아웃
        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 8,
            Padding = new Padding(20),
            BackColor = Background
        };

        layout.ColumnStyles.Add(
            new ColumnStyle(SizeType.Percent, 100));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 78));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 44));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 150));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 46));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 48));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 66));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Percent, 100));

        layout.RowStyles.Add(
            new RowStyle(SizeType.Absolute, 50));

        Controls.Add(layout);

        // ==================================================
        // 제목 영역
        // ==================================================

        var header = new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = Dark,
            Margin = new Padding(0, 0, 0, 8)
        };

        var title = new Label
        {
            Text = "MULTI-MSI COMPARISON",
            Font = new Font(
                "Segoe UI", 19, FontStyle.Bold),
            ForeColor = Color.White,
            AutoSize = true,
            Location = new Point(18, 8)
        };

        var subtitle = new Label
        {
            Text = "다중 MSI 패키지 구조 및 위험 지표 비교",
            ForeColor = Color.FromArgb(203, 213, 225),
            AutoSize = true,
            Location = new Point(20, 42)
        };

        header.Controls.Add(title);
        header.Controls.Add(subtitle);
        layout.Controls.Add(header, 0, 0);

        // ==================================================
        // 파일 관리 영역
        // ==================================================

        var fileBar = MakeBar();

        addButton = MakeButton("MSI 파일 추가", 145);
        removeButton = MakeButton("선택 제거", 120);
        resetButton = MakeButton("초기화", 100);

        countLabel.AutoSize = true;
        countLabel.Margin = new Padding(15, 12, 0, 0);

        fileBar.Controls.Add(addButton);
        fileBar.Controls.Add(removeButton);
        fileBar.Controls.Add(resetButton);
        fileBar.Controls.Add(countLabel);

        layout.Controls.Add(fileBar, 0, 1);

        packageList.Dock = DockStyle.Fill;
        packageList.SelectionMode =
            SelectionMode.MultiExtended;

        packageList.HorizontalScrollbar = true;
        packageList.IntegralHeight = false;
        packageList.BackColor = Color.White;

        layout.Controls.Add(packageList, 0, 2);

        // ==================================================
        // 분석 옵션
        // ==================================================

        var optionBar = MakeBar();

        var modeLabel = new Label
        {
            Text = "비교 방식",
            AutoSize = true,
            Margin = new Padding(0, 12, 8, 0)
        };

        modeBox.DropDownStyle =
            ComboBoxStyle.DropDownList;

        modeBox.Width = 160;
        modeBox.Margin = new Padding(0, 7, 20, 0);

        modeBox.Items.Add(
            MsiMultiComparisonMode.Baseline);

        modeBox.Items.Add(
            MsiMultiComparisonMode.Pairwise);

        modeBox.SelectedIndex = 0;

        aclBox.Text = "ACL 분석 포함";
        aclBox.AutoSize = true;
        aclBox.Checked = true;
        aclBox.Margin = new Padding(0, 10, 0, 0);

        optionBar.Controls.Add(modeLabel);
        optionBar.Controls.Add(modeBox);
        optionBar.Controls.Add(aclBox);

        layout.Controls.Add(optionBar, 0, 3);

        // ==================================================
        // 분석 실행 및 취소
        // ==================================================

        var runBar = MakeBar();

        analyzeButton =
            MakeButton("비교 분석 실행", 180, true);

        cancelButton =
            MakeButton("분석 취소", 120);

        runBar.Controls.Add(analyzeButton);
        runBar.Controls.Add(cancelButton);

        layout.Controls.Add(runBar, 0, 4);

        // ==================================================
        // 분석 상태
        // ==================================================

        statusLabel.Dock = DockStyle.Fill;
        statusLabel.BackColor = Color.White;
        statusLabel.Padding = new Padding(12, 8, 12, 8);
        statusLabel.TextAlign =
            ContentAlignment.MiddleLeft;

        statusLabel.Font = new Font(
            "Malgun Gothic", 10, FontStyle.Bold);

        layout.Controls.Add(statusLabel, 0, 5);

        // ==================================================
        // 분석 결과 출력
        // ==================================================

        resultBox.Dock = DockStyle.Fill;
        resultBox.Multiline = true;
        resultBox.ReadOnly = true;
        resultBox.WordWrap = false;
        resultBox.ScrollBars = ScrollBars.Both;
        resultBox.BackColor = Color.White;
        resultBox.ForeColor = Dark;

        resultBox.Font = new Font(
            "Consolas", 10);

        layout.Controls.Add(resultBox, 0, 6);

        // ==================================================
        // 보고서 저장
        // ==================================================

        var reportBar = MakeBar();

        reportBar.FlowDirection =
            FlowDirection.RightToLeft;

        htmlButton =
            MakeButton("HTML 보고서 저장", 175);

        txtButton =
            MakeButton("TXT 보고서 저장", 165);

        reportBar.Controls.Add(htmlButton);
        reportBar.Controls.Add(txtButton);

        layout.Controls.Add(reportBar, 0, 7);

        // ==================================================
        // 이벤트 연결
        // ==================================================

        addButton.Click += (_, _) => AddPackages();
        removeButton.Click += (_, _) => RemovePackages();
        resetButton.Click += (_, _) => ResetPackages();

        analyzeButton.Click += async (_, _) =>
            await RunAnalysisAsync();

        cancelButton.Click += (_, _) =>
        {
            cancellation?.Cancel();

            cancelButton.Enabled = false;

            statusLabel.Text =
                "취소 요청됨 - 현재 작업 종료 대기 중";
        };

        txtButton.Click += (_, _) =>
            SaveReport(false);

        htmlButton.Click += (_, _) =>
            SaveReport(true);

        modeBox.SelectedIndexChanged += (_, _) =>
            InvalidateResult();

        aclBox.CheckedChanged += (_, _) =>
            InvalidateResult();

        packageList.SelectedIndexChanged += (_, _) =>
            UpdateControls();

        // 분석 도중 창이 닫히지 않도록 보호
        FormClosing += (_, e) =>
        {
            if (!busy)
                return;

            e.Cancel = true;

            cancellation?.Cancel();

            statusLabel.Text =
                "분석 취소 요청됨 - 종료 후 창을 닫을 수 있습니다.";
        };

        // 메인 화면에서 선택한 MSI를 첫 번째 입력으로 사용
        if (!string.IsNullOrWhiteSpace(initialMsiPath))
        {
            TryAddPackage(initialMsiPath);
        }

        InvalidateResult();
    }

    // 공통 버튼 생성
    private static Button MakeButton(
        string text,
        int width,
        bool primary = false)
    {
        var button = new Button
        {
            Text = text,
            Width = width,
            Height = 35,
            Margin = new Padding(0, 4, 8, 4),
            BackColor = primary
                ? Primary
                : Color.FromArgb(51, 65, 85),

            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Cursor = Cursors.Hand
        };

        button.FlatAppearance.BorderSize = 0;

        return button;
    }

    // 공통 버튼 배치 영역
    private static FlowLayoutPanel MakeBar()
    {
        return new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = false,
            Margin = new Padding(0),
            Padding = new Padding(0)
        };
    }

    // 여러 MSI 파일을 한 번에 선택
    private void AddPackages()
    {
        if (busy)
            return;

        using var dialog = new OpenFileDialog
        {
            Title = "비교 대상 MSI 파일 선택",
            Filter = "MSI 패키지 (*.msi)|*.msi",
            Multiselect = true,
            CheckFileExists = true,
            RestoreDirectory = true
        };

        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;

        int added = 0;
        int skipped = 0;

        foreach (string path in dialog.FileNames)
        {
            if (TryAddPackage(path))
                added++;
            else
                skipped++;
        }

        if (added > 0)
            InvalidateResult();

        if (skipped > 0)
        {
            MessageBox.Show(
                this,
                $"추가: {added}개\n제외: {skipped}개\n" +
                "중복 경로, 잘못된 경로 또는 개수 제한을 확인하세요.",
                "MSI 파일 추가",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
    }

    // 중복 입력 및 최대 패키지 개수 제한
    private bool TryAddPackage(string path)
    {
        if (packageList.Items.Count >=
            MsiMultiAnalysisOptions.AbsoluteMaxPackages)
        {
            return false;
        }

        try
        {
            if (!Path.IsPathFullyQualified(path) ||
                path.Length < 3 ||
                !char.IsAsciiLetter(path[0]) ||
                path[1] != ':' ||
                (path[2] != '\\' && path[2] != '/') ||
                path.IndexOf(':', 2) >= 0)
            {
                return false;
            }

            string fullPath = Path.GetFullPath(path);

            if (!string.Equals(
                Path.GetExtension(fullPath),
                ".msi",
                StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            bool duplicate = packageList.Items
                .Cast<string>()
                .Any(x => string.Equals(
                    x,
                    fullPath,
                    StringComparison.OrdinalIgnoreCase));

            if (duplicate)
                return false;

            packageList.Items.Add(fullPath);

            return true;
        }
        catch
        {
            return false;
        }
    }

    // 선택한 패키지 제거
    private void RemovePackages()
    {
        if (busy)
            return;

        var selected = packageList.SelectedIndices
            .Cast<int>()
            .OrderByDescending(x => x)
            .ToArray();

        foreach (int index in selected)
        {
            packageList.Items.RemoveAt(index);
        }

        if (selected.Length > 0)
            InvalidateResult();
    }

    // 입력 및 이전 분석 결과 초기화
    private void ResetPackages()
    {
        if (busy)
            return;

        packageList.Items.Clear();

        InvalidateResult();
    }

    // 입력 또는 옵션 변경 시 이전 보고서 사용 방지
    private void InvalidateResult()
    {
        if (busy)
            return;

        LatestResult = null;

        reportSummary = "";
        reportEvidence = "";
        reportLimitations = "";

        resultBox.Clear();

        statusLabel.ForeColor = Dark;

        statusLabel.Text =
            "서로 다른 MSI 파일을 두 개 이상 선택하세요.\r\n" +
            "Baseline은 첫 번째 분석 가능한 MSI를 기준으로 비교합니다.";

        UpdateControls();
    }

    // 현재 작업 상태에 따른 버튼 활성화
    private void UpdateControls()
    {
        countLabel.Text =
            $"선택: {packageList.Items.Count} / " +
            MsiMultiAnalysisOptions.AbsoluteMaxPackages;

        packageList.Enabled = !busy;
        modeBox.Enabled = !busy;
        aclBox.Enabled = !busy;

        addButton.Enabled =
            !busy &&
            packageList.Items.Count <
                MsiMultiAnalysisOptions.AbsoluteMaxPackages;

        removeButton.Enabled =
            !busy &&
            packageList.SelectedItems.Count > 0;

        resetButton.Enabled =
            !busy &&
            packageList.Items.Count > 0;

        analyzeButton.Enabled =
            !busy &&
            packageList.Items.Count >= 2;

        cancelButton.Enabled = busy;

        bool reportReady =
            !busy &&
            LatestResult is not null &&
            !string.IsNullOrWhiteSpace(reportSummary);

        txtButton.Enabled = reportReady;
        htmlButton.Enabled = reportReady;
    }

    // UI 응답성을 유지하며 비교 분석 수행
    private async Task RunAnalysisAsync()
    {
        if (busy || packageList.Items.Count < 2)
            return;

        InvalidateResult();

        string[] paths =
            packageList.Items.Cast<string>().ToArray();

        var options = new MsiMultiAnalysisOptions
        {
            ComparisonMode =
                (MsiMultiComparisonMode)modeBox.SelectedItem!,

            IncludeAclAnalysis = aclBox.Checked,

            MaxPackages =
                MsiMultiAnalysisOptions.AbsoluteMaxPackages
        };

        using var cts = new CancellationTokenSource();

        cancellation = cts;
        busy = true;

        UpdateControls();

        statusLabel.Text =
            "다중 MSI 비교 분석 진행 중...";

        try
        {
            // MSI 분석 및 문자열 생성은 작업 스레드에서 수행
            var output = await Task.Run(() =>
            {
                var result = MsiMultiAnalysisEngine.Analyze(
                    paths,
                    options,
                    cts.Token);

                return (
                    Result: result,
                    Summary:
                        MsiMultiAnalysisFormatter.FormatSummary(result),
                    Evidence:
                        MsiMultiAnalysisFormatter.Format(result),
                    Limitations:
                        MsiMultiAnalysisFormatter.FormatLimitations(result)
                );
            });

            LatestResult = output.Result;

            reportSummary = output.Summary;
            reportEvidence = output.Evidence;
            reportLimitations = output.Limitations;

            statusLabel.Text =
                $"상태: {LatestResult.Status}    " +
                $"패키지: {LatestResult.Packages.Count}개    " +
                $"비교: {LatestResult.Comparisons.Count}쌍\r\n" +
                $"관측 차이: {LatestResult.Comparisons.Sum(x => x.ObservationDifferenceCount)}개    " +
                $"증거 부족: {LatestResult.Comparisons.Sum(x => x.UnavailableCount)}개";

            statusLabel.ForeColor =
                LatestResult.Status ==
                    MsiMultiAnalysisStatus.Completed
                    ? Color.FromArgb(21, 128, 61)
                    : LatestResult.Status ==
                        MsiMultiAnalysisStatus.Failed ||
                      LatestResult.Status ==
                        MsiMultiAnalysisStatus.InvalidInput
                        ? Color.FromArgb(185, 28, 28)
                        : Color.FromArgb(161, 98, 7);

            // 전체 보고서는 보관하되 화면 출력량은 제한
            string display =
                reportSummary +
                Environment.NewLine +
                reportEvidence +
                Environment.NewLine +
                reportLimitations;

            const int maxDisplayCharacters = 500000;

            if (display.Length > maxDisplayCharacters)
            {
                display =
                    display.Substring(0, maxDisplayCharacters) +
                    Environment.NewLine +
                    "[화면 출력 제한 - 전체 결과는 보고서에서 확인하세요.]";
            }

            resultBox.Text = display;

            resultBox.SelectionStart = 0;
            resultBox.SelectionLength = 0;
            resultBox.ScrollToCaret();
        }
        catch (Exception ex)
        {
            LatestResult = null;

            reportSummary = "";
            reportEvidence = "";
            reportLimitations = "";

            statusLabel.ForeColor =
                Color.FromArgb(185, 28, 28);

            statusLabel.Text =
                "분석 결과 처리 실패";

            resultBox.Text =
                $"Analysis error: {ex.GetType().Name}";
        }
        finally
        {
            cancellation = null;
            busy = false;

            UpdateControls();
        }
    }

    // 기존 파일을 덮어쓰지 않는 독립 보고서 저장
    private void SaveReport(bool html)
    {
        if (busy ||
            LatestResult is null ||
            string.IsNullOrWhiteSpace(reportSummary))
        {
            return;
        }

        string extension = html ? ".html" : ".txt";

        using var dialog = new SaveFileDialog
        {
            Title = "다중 MSI 비교 보고서 저장",

            Filter = html
                ? "HTML 보고서 (*.html)|*.html"
                : "TXT 보고서 (*.txt)|*.txt",

            DefaultExt = extension.TrimStart('.'),
            AddExtension = true,
            OverwritePrompt = true,
            RestoreDirectory = true,

            FileName =
                "MSI_Multi_Comparison_" +
                DateTime.Now.ToString("yyyyMMdd_HHmmss") +
                extension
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
                    "보고서 확장자가 올바르지 않습니다.");
            }

            // 기존 보고서 모듈은 임시 파일에만 기록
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

            // CreateNew를 사용하여 기존 파일 덮어쓰기 방지
            using (var source = new FileStream(
                tempPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read))
            using (var destination = new FileStream(
                dialog.FileName,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None))
            {
                source.CopyTo(destination);
                destination.Flush();
            }

            MessageBox.Show(
                this,
                "다중 MSI 비교 보고서를 저장했습니다.",
                "저장 완료",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                this,
                "보고서 저장 실패: " +
                ex.GetType().Name +
                "\r\n기존 파일은 덮어쓰지 않습니다.",
                "저장 실패",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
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
                    // 임시 보고서 삭제 실패가
                    // 기존 분석 결과에 영향을 주지 않도록 처리
                }
            }
        }
    }
}
