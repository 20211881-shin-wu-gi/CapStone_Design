using System;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

public class AnalyzerForm : Form
{
    private static readonly Color Background = Color.FromArgb(11, 18, 32);
    private static readonly Color Surface = Color.FromArgb(23, 35, 56);
    private static readonly Color TextPrimary = Color.FromArgb(248, 250, 252);
    private static readonly Color TextMuted = Color.FromArgb(148, 163, 184);
    private static readonly Color Accent = Color.FromArgb(96, 165, 250);
    private static readonly Color Warning = Color.FromArgb(251, 191, 36);

    private readonly Label fileNameValue;
    private readonly Label productValue;
    private readonly Label riskValue;
    private readonly Label writableValue;
    private readonly Label verificationValue;
    private readonly Label actionNameValue;
    private readonly Label actionTypeValue;
    private readonly Label executionValue;
    private readonly Label impersonationValue;

    // CustomAction 분류 결과 표시
    private readonly Label actionBaseTypeValue;
    private readonly Label actionKindValue;

    private readonly Label reasonValue;
    private readonly TextBox resultBox;
    private string selectedMsiPath = "";

    // 마지막 통합 증거 분석 결과
    private DynamicEvidenceAnalysisResult? latestDynamicEvidence;

    // 마지막 MSI 분석에 대한 통합 위험 판정 결과
    private IntegratedRiskAnalysisResult? latestIntegratedRisk;

    // 마지막으로 완료된 MSI 분석 보고서 데이터
    private string reportSummary = "";
    private string reportEvidence = "";
    // 분석 결과에 따른 동적 제한 사항
    private string reportLimitations = "";

    // 분석 완료 여부
    private bool reportReady = false;

    private string latestIntegrityReport = "";

    // 보고서 저장 버튼
    private readonly Button reportButton;

    // AI 보조 분석 버튼과 현재 분석에 연결된 결과
    private readonly Button aiAnalysisButton;
    private AiAnalysisServiceResult? latestAiAnalysis;

    public AnalyzerForm()
    {
        Text = "MSI Security Analyzer";
        ClientSize = new Size(1200, 920);
        MinimumSize = new Size(1100, 800);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Background;
        ForeColor = TextPrimary;
        Font = new Font("Malgun Gothic", 10);
        AutoScroll = true;

        var header = new Panel
        {
            Location = new Point(30, 20),
            Size = new Size(1140, 75),
            BackColor = Background
        };

        var title = new Label
        {
            Text = "◆  MSI Security Analyzer",
            Font = new Font("Segoe UI", 22, FontStyle.Bold),
            ForeColor = TextPrimary,
            Location = new Point(0, 0),
            AutoSize = true
        };

        var subTitle = new Label
        {
            Text = "SECURITY ASSESSMENT CONSOLE",
            Font = new Font("Segoe UI", 9),
            ForeColor = TextMuted,
            Location = new Point(43, 48),
            AutoSize = true
        };

        header.Controls.Add(title);
        header.Controls.Add(subTitle);
        Controls.Add(header);

        // 독립적인 증거 파일 무결성 검사 창
        var integrityButton = new Button
        {
            Text = "증거 무결성 검사",
            Location = new Point(530, 15),
            Size = new Size(185, 43),
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Font = new Font("Malgun Gothic", 10)
        };

        integrityButton.FlatAppearance.BorderSize = 0;

        integrityButton.Click += (_, _) =>
        {
            using var integrityForm =
                new EvidenceIntegrityForm(selectedMsiPath);

            integrityForm.ShowDialog(this);

            var integrityResult = integrityForm.LatestResult;

            if (integrityResult != null &&
                reportReady &&
                latestDynamicEvidence != null &&
                integrityForm.MatchesMsiPath(selectedMsiPath))
            {
                DynamicEvidenceIntegrityLinker.Attach(
                    latestDynamicEvidence,
                    integrityResult);

                // 기존 보고서와 별도로 무결성 결과 보관
                latestIntegrityReport =
                    EvidenceIntegrityFormatter.Format(
                        integrityResult);

                resultBox.AppendText(
                    Environment.NewLine +
                    latestIntegrityReport);
            }
        };

        header.Controls.Add(integrityButton);

        // 기존 헤더 버튼과 겹치지 않는 추가 분석 메뉴
        var comparisonMenu = new ContextMenuStrip();

        var comparisonItem =
            new ToolStripMenuItem("설치·복구 비교 분석");

        comparisonItem.Click += (_, _) =>
        {
            using var comparisonForm =
                new MsiExecutionComparisonForm(
                    selectedMsiPath);

            comparisonForm.ShowDialog(this);
        };

        comparisonMenu.Items.Add(comparisonItem);

        // 독립적인 다중 MSI 비교 분석 메뉴
        var multiComparisonItem =
            new ToolStripMenuItem("다중 MSI 비교 분석");

        multiComparisonItem.Click += (_, _) =>
        {
            using var multiForm =
                new MsiMultiAnalysisForm(selectedMsiPath);

            multiForm.ShowDialog(this);
        };

        comparisonMenu.Items.Add(multiComparisonItem);

        var integratedRiskItem =
            new ToolStripMenuItem("통합 위험 판정");

        integratedRiskItem.Click += (_, _) =>
        {
            if (!reportReady || latestIntegratedRisk == null)
            {
                MessageBox.Show(
                    this,
                    "통합 위험 판정이 포함된 MSI 분석을 먼저 완료해 주세요.",
                    "통합 위험 판정",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);

                return;
            }

            using var riskForm =
                new IntegratedRiskForm(latestIntegratedRisk);

            riskForm.ShowDialog(this);
        };

        comparisonMenu.Items.Add(integratedRiskItem);

        // 기존 제목 영역에서 추가 분석 메뉴 제공
        var additionalAnalysisButton = new Button
        {
            Text = "추가 분석 ▼",
            Location = new Point(365, 44),
            Size = new Size(145, 28),
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Font = new Font("Malgun Gothic", 9)
        };

        additionalAnalysisButton.FlatAppearance.BorderSize = 0;

        additionalAnalysisButton.Click += (_, _) =>
        {
            comparisonMenu.Show(
                additionalAnalysisButton,
                new Point(0, additionalAnalysisButton.Height));
        };

        additionalAnalysisButton.Disposed += (_, _) =>
            comparisonMenu.Dispose();

        header.Controls.Add(additionalAnalysisButton);
        additionalAnalysisButton.BringToFront();


        // 독립적인 파일 접근 권한 검사 버튼
        var effectiveAccessButton = new Button
        {
            Text = "파일 접근 권한 검사",
            Location = new Point(930, 15),
            Size = new Size(185, 43),
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.White,
            Font = new Font("Malgun Gothic", 9, FontStyle.Bold),
            FlatStyle = FlatStyle.Flat,
            Cursor = Cursors.Hand
        };

        effectiveAccessButton.FlatAppearance.BorderSize = 0;

        effectiveAccessButton.Click += (_, _) =>
            SelectEffectiveAccessFile();

        header.Controls.Add(effectiveAccessButton);


        // 분석 보고서 저장 버튼
        reportButton = new Button
        {
            Text = "보고서 저장",
            Location = new Point(730, 15),
            Size = new Size(185, 43),
            BackColor = Color.FromArgb(37, 99, 235),
            ForeColor = Color.White,
            Font = new Font("Malgun Gothic", 9, FontStyle.Bold),
            FlatStyle = FlatStyle.Flat,
            Cursor = Cursors.Hand,
            Enabled = false
        };

        reportButton.FlatAppearance.BorderSize = 0;

        reportButton.Click += (_, _) =>
            SaveAnalysisReport();

        header.Controls.Add(reportButton);


        var filePanel = MakePanel(30, 105, 1140, 115);
        AddLabel(filePanel, "분석 대상 파일", 20, 12, 10, TextMuted);

        fileNameValue = AddLabel(
            filePanel, "선택된 MSI 파일 없음",
            20, 40, 15, TextPrimary, true);

        productValue = AddLabel(
            filePanel, "MSI 파일을 선택하면 제품 정보가 표시됩니다.",
            20, 77, 9, TextMuted);

        var selectButton = new Button
        {
            Text = "MSI 파일 선택",
            Location = new Point(930, 38),
            Size = new Size(185, 43),
            BackColor = Color.FromArgb(37, 99, 235),
            ForeColor = Color.White,
            Font = new Font("Malgun Gothic", 10, FontStyle.Bold),
            FlatStyle = FlatStyle.Flat,
            Cursor = Cursors.Hand
        };

        selectButton.FlatAppearance.BorderSize = 0;
        selectButton.Click += (_, _) => SelectMsi();
        filePanel.Controls.Add(selectButton);

        var sysmonButton = new Button
        {
            Text = "Sysmon 이벤트 조회",
            Location = new Point(730, 38),
            Size = new Size(185, 43),
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.White,
            Font = new Font("Malgun Gothic", 9, FontStyle.Bold),
            FlatStyle = FlatStyle.Flat,
            Cursor = Cursors.Hand
        };

        sysmonButton.FlatAppearance.BorderSize = 0;
        sysmonButton.Click += (_, _) => { using var window = new SysmonForm(); window.ShowDialog(this); };
        filePanel.Controls.Add(sysmonButton);

        var logButton = new Button
        {
            Text = "MSI 로그 분석",
            Location = new Point(530, 38),
            Size = new Size(185, 43),
            BackColor = Color.FromArgb(51, 65, 85),
            ForeColor = Color.White,
            Font = new Font("Malgun Gothic", 9, FontStyle.Bold),
            FlatStyle = FlatStyle.Flat,
            Cursor = Cursors.Hand
        };

        logButton.FlatAppearance.BorderSize = 0;
        logButton.Click += (_, _) =>
        {
            using var window = new MsiLogForm(selectedMsiPath);
            window.ShowDialog(this);
        };

        filePanel.Controls.Add(logButton);

        var riskPanel = MakePanel(30, 240, 360, 125);
        var writablePanel = MakePanel(405, 240, 360, 125);
        var verificationPanel = MakePanel(780, 240, 390, 125);

        riskValue = AddStatusCard(riskPanel, "위험 판정");
        writableValue = AddStatusCard(writablePanel, "사용자 쓰기 권한");
        verificationValue = AddStatusCard(verificationPanel, "실행 검증");

        
        // CustomAction 분석 패널
        var actionPanel = MakePanel(30, 385, 1140, 170);

        AddLabel(
            actionPanel,
            "CustomAction 분석",
            20, 15, 13, TextPrimary, true);

        // 항목 제목
        AddLabel(actionPanel, "Action Name", 20, 62, 9, TextMuted);
        AddLabel(actionPanel, "Action Type", 245, 62, 9, TextMuted);
        AddLabel(actionPanel, "Base Type", 425, 62, 9, TextMuted);
        AddLabel(actionPanel, "Execution Type", 585, 62, 9, TextMuted);
        AddLabel(actionPanel, "Execution Mode", 785, 62, 9, TextMuted);
        AddLabel(actionPanel, "Impersonation", 985, 62, 9, TextMuted);

        // 분석 결과 표시
        actionNameValue = AddLabel(
            actionPanel, "-", 20, 92, 11, TextPrimary, true);

        actionTypeValue = AddLabel(
            actionPanel, "-", 245, 92, 11, TextPrimary, true);

        actionBaseTypeValue = AddLabel(
            actionPanel, "-", 425, 92, 11, TextPrimary, true);

        actionKindValue = AddLabel(
            actionPanel, "-", 585, 92, 11, TextPrimary, true);

        executionValue = AddLabel(
            actionPanel, "-", 785, 92, 11, TextPrimary, true);

        impersonationValue = AddLabel(
            actionPanel, "-", 985, 92, 11, TextPrimary, true);


        var reasonPanel = MakePanel(30, 575, 1140, 125);
        AddLabel(reasonPanel, "위험 분석 근거", 20, 15, 13, TextPrimary, true);

        reasonValue = AddLabel(
            reasonPanel,
            "분석할 MSI 파일을 선택해 주세요.",
            20, 53, 10, TextMuted);

        reasonValue.MaximumSize = new Size(1090, 60);
        reasonValue.AutoSize = true;

        var logPanel = MakePanel(30, 720, 1140, 410);
        AddLabel(logPanel, "상세 분석 로그", 20, 10, 11, TextPrimary, true);

        resultBox = new TextBox
        {
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Both,
            WordWrap = false,
            Font = new Font("Consolas", 9),
            Location = new Point(20, 42),
            Size = new Size(1100, 350),
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(203, 213, 225),
            BorderStyle = BorderStyle.None
        };

        logPanel.Controls.Add(resultBox);

        // 기존 통합 위험 판정을 설명하는 AI 보조 분석 기능
        aiAnalysisButton = UiControlFactory.CreateButton(
            "AI 보조 분석", true);

        aiAnalysisButton.Enabled = false;

        aiAnalysisButton.Click += (_, _) =>
            OpenAiAnalysis();

        // 기존 분석 컨트롤과 이벤트를 유지하며 공통 화면 적용
        UiDashboardLayout.Apply(
            this,
            title,
            subTitle,
            new Button[]
            {
                selectButton,
                effectiveAccessButton,
                logButton,
                sysmonButton,
                integrityButton,
                additionalAnalysisButton,
                aiAnalysisButton,
                reportButton
            },
            fileNameValue,
            productValue,
            riskValue,
            writableValue,
            verificationValue,
            new Label[]
            {
                actionNameValue,
                actionTypeValue,
                actionBaseTypeValue,
                actionKindValue,
                executionValue,
                impersonationValue
            },
            reasonValue,
            resultBox);
    }


    // 현재 통합 위험 판정에 대한 AI 보조 분석 창 표시
    private void OpenAiAnalysis()
    {
        if (!reportReady || latestIntegratedRisk == null)
            return;

        var source = latestIntegratedRisk;

        using var form = new AiAnalysisForm(
            source, latestAiAnalysis);

        form.ShowDialog(this);

        // 현재 분석 결과와 연결된 경우에만 보관
        if (reportReady &&
            ReferenceEquals(source, latestIntegratedRisk))
        {
            latestAiAnalysis = form.LatestResult;
        }
    }

    // 완료된 MSI 분석 결과를 외부 보고서로 저장
    private void SaveAnalysisReport()
    {
        if (!reportReady)
        {
            MessageBox.Show(
                this,
                "MSI 분석을 먼저 완료해 주세요.",
                "보고서 저장",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);

            return;
        }

        string baseName =
            Path.GetFileNameWithoutExtension(selectedMsiPath);

        using var dialog = new SaveFileDialog
        {
            Title = "MSI 보안 분석 보고서 저장",
            Filter =
                "HTML 보고서 (*.html)|*.html|" +
                "텍스트 보고서 (*.txt)|*.txt",

            FileName =
                $"{baseName}_SecurityReport_{DateTime.Now:yyyyMMdd_HHmmss}",

            FilterIndex = 1,
            AddExtension = true,
            OverwritePrompt = true
        };

        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;

        try
        {
            string extension =
                Path.GetExtension(dialog.FileName)
                    .ToLowerInvariant();

            // 현재 분석에 연결된 AI 보조 설명만 보고서에 추가
            string finalReportEvidence =
                reportEvidence +
                Environment.NewLine +
                latestIntegrityReport +
                Environment.NewLine +
                AiReportFormatter.Format(
                    latestIntegratedRisk,
                    latestAiAnalysis);

            // 선택한 파일 형식에 따라 보고서 생성
            if (extension == ".html")
            {
                ReportExporter.ExportHtml(
                    dialog.FileName,
                    reportSummary,
                    finalReportEvidence,
                    reportLimitations);
            }
            else if (extension == ".txt")
            {
                ReportExporter.ExportText(
                    dialog.FileName,
                    reportSummary,
                    finalReportEvidence,
                    reportLimitations);
            }
            else
            {
                MessageBox.Show(
                    this,
                    "HTML 또는 TXT 형식으로 저장해 주세요.",
                    "지원하지 않는 형식",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);

                return;
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                this,
                "보고서 저장 실패:\r\n" + ex.Message,
                "저장 오류",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }
    }

    // MSI 분석과 별도로 일반 파일의 접근 권한 검사
    private void SelectEffectiveAccessFile()
    {
        using var dialog = new OpenFileDialog
        {
            Filter = "모든 파일 (*.*)|*.*",
            Title = "접근 권한을 검사할 파일 선택",
            CheckFileExists = true,
            Multiselect = false
        };

        // 파일 선택을 취소하면 기존 화면 유지
        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;

        try
        {
            // 기존 유효 권한 분석 모듈 재사용
            string result =
                EffectiveAccessAnalyzer.Analyze(dialog.FileName);

            // 기존 MSI 분석 결과와 혼동하지 않도록
            // 독립적인 결과 창에 접근 검사 결과 표시
            using var window = new Form
            {
                Text = "Effective Access Analysis",
                Size = new Size(850, 420),
                MinimumSize = new Size(600, 300),
                StartPosition = FormStartPosition.CenterParent,
                BackColor = Background,
                ForeColor = TextPrimary
            };

            var accessResultBox = new TextBox
            {
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Both,
                WordWrap = false,
                Dock = DockStyle.Fill,
                Font = new Font("Consolas", 10),
                BackColor = Color.FromArgb(15, 23, 42),
                ForeColor = TextPrimary,
                Text = result
            };

            window.Controls.Add(accessResultBox);
            window.ShowDialog(this);
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                this,
                "파일 접근 권한 검사 실패:\r\n" + ex.Message,
                "분석 오류",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }
    }

    private Panel MakePanel(int x, int y, int width, int height)
    {
        var panel = new Panel
        {
            Location = new Point(x, y),
            Size = new Size(width, height),
            BackColor = Surface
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

    private Label AddStatusCard(Panel panel, string heading)
    {
        AddLabel(panel, heading, 20, 18, 10, TextMuted);

        return AddLabel(
            panel, "분석 전", 20, 55, 20, TextPrimary, true);
    }

    private void SelectMsi()
    {
        using var dialog = new OpenFileDialog
        {
            Filter = "Windows Installer (*.msi)|*.msi",
            Title = "분석할 MSI 파일 선택"
        };

        if (dialog.ShowDialog() != DialogResult.OK)
            return;

        selectedMsiPath = dialog.FileName;
        // 이전 MSI 분석 보고서 초기화
        reportReady = false;
        latestDynamicEvidence = null;
        latestIntegratedRisk = null;

        // 이전 MSI의 AI 설명이 재사용되지 않도록 초기화
        latestAiAnalysis = null;
        aiAnalysisButton.Enabled = false;
        latestIntegrityReport = "";
        reportSummary = "";
        reportEvidence = "";
        reportLimitations = "";
        reportButton.Enabled = false;
        fileNameValue.Text = Path.GetFileName(dialog.FileName);
        productValue.Text = "분석 중...";
        riskValue.Text = "분석 중";
        writableValue.Text = "분석 중";
        verificationValue.Text = "NOT VERIFIED";
        actionNameValue.Text = "-";
        actionTypeValue.Text = "-";
        actionBaseTypeValue.Text = "-";
        actionKindValue.Text = "-";
        executionValue.Text = "-";
        impersonationValue.Text = "-";
        reasonValue.Text = "분석 중...";
        resultBox.Clear();

        try
        {
            // MSI 데이터베이스를 읽기 전용으로 열기
            IntPtr database =
                MsiDatabaseReader.OpenDatabase(dialog.FileName);

            try
            {
                string product = GetProperty(database, "ProductName");
                string version = GetProperty(database, "ProductVersion");
                string manufacturer = GetProperty(database, "Manufacturer");

                productValue.Text =
                    $"{product}  |  v{version}  |  {manufacturer}";

                var output = new StringBuilder();
                output.AppendLine($"File: {dialog.FileName}");
                output.AppendLine($"Product: {product} ({version})");
                output.AppendLine();

                // MSI Property 테이블 분석
                List<MsiPropertyInfo>? properties = null;

                output.AppendLine(
                    "========== MSI PROPERTY ANALYSIS ==========");

                try
                {
                    bool hasPropertyTable =
                        MsiDatabaseReader.TableExists(
                            database, "Property");

                    properties =
                        MsiPropertyAnalyzer.Read(database);

                    string propertyTableStatus =
                        !hasPropertyTable
                            ? "NOT PRESENT"
                            : properties.Count == 0
                                ? "EMPTY"
                                : "PRESENT";

                    output.AppendLine(
                        $"Table Status: {propertyTableStatus}");

                    output.AppendLine(
                        $"Total Properties: {properties.Count}");

                    foreach (var property in properties)
                    {
                        // Property 실제 값은 상세 로그에 출력하지 않음
                        output.AppendLine(
                            $"Property: {property.Property}");

                        output.AppendLine(
                            $"Kind: {property.Kind}");

                        output.AppendLine(
                            $"Analysis Status: {property.AnalysisStatus}");

                        output.AppendLine(
                            $"Has Static Value: {property.HasStaticValue}");

                        output.AppendLine(
                            $"Secure Property: {property.IsListedInSecureCustomProperties}");

                        output.AppendLine(
                            $"Hidden Property: {property.IsListedInMsiHiddenProperties}");

                        output.AppendLine(
                            "Property Value: NOT DISPLAYED");

                        output.AppendLine(
                            "Runtime Value Verified: False");

                        output.AppendLine(
                            new string('-', 40));
                    }
                }
                catch (Exception ex)
                {
                    properties = null;

                    output.AppendLine("Table Status: ERROR");

                    output.AppendLine(
                        $"Error Type: {ex.GetType().Name}");

                    output.AppendLine(
                        "Note: CustomAction analysis will continue.");

                    reportLimitations +=
                        "- Property 테이블 분석을 완료하지 못했습니다." +
                        Environment.NewLine;
                }

                output.AppendLine(
                    "Note: Static Property values may differ from runtime values.");

                output.AppendLine();

                reportLimitations +=
                    "- Property 분석은 정적 테이블 정보를 기반으로 하며 실제 실행 시점의 값은 별도 검증이 필요합니다." +
                    Environment.NewLine;

                // Directory 분석 결과를 Component 분석에서도 재사용
                List<MsiDirectoryInfo>? directories = null;

                // MSI Directory 테이블 분석
                output.AppendLine(
                    "========== MSI DIRECTORY ANALYSIS ==========");

                try
                {
                    // Directory 테이블 존재 여부 확인
                    bool hasDirectoryTable =
                        MsiDatabaseReader.TableExists(
                            database, "Directory");

                    if (!hasDirectoryTable)
                    {
                        output.AppendLine("Table Status: NOT PRESENT");
                        output.AppendLine("Total Directories: 0");

                        // 테이블 미존재와 분석 오류를 구분
                        directories = new List<MsiDirectoryInfo>();
                    }
                    else
                    {
                        // Directory 테이블의 전체 레코드 수집
                        directories =
                            MsiDirectoryAnalyzer.Read(database);

                        output.AppendLine(
                            directories.Count > 0
                                ? "Table Status: PRESENT"
                                : "Table Status: EMPTY");

                        output.AppendLine(
                            $"Total Directories: {directories.Count}");

                        output.AppendLine();

                        // 개별 디렉터리 정보 출력
                        foreach (MsiDirectoryInfo directory in directories)
                        {
                            string parent =
                                string.IsNullOrEmpty(directory.ParentDirectory)
                                    ? "(none)"
                                    : directory.ParentDirectory;

                            output.AppendLine(
                                $"Directory Key    : {directory.Directory}");

                            output.AppendLine(
                                $"Parent Directory : {parent}");

                            output.AppendLine(
                                $"DefaultDir       : {directory.DefaultDir}");

                            // DefaultDir 형식 해석 결과 출력
                            output.AppendLine(
                                $"Parse Status     : " +
                                $"{(directory.IsDefaultDirValid ? "PARSED" : "INVALID FORMAT")}");

                            if (directory.IsDefaultDirValid)
                            {
                                output.AppendLine(
                                    $"Target Short Name: {directory.TargetShortName}");

                                output.AppendLine(
                                    $"Target Long Name : {directory.TargetLongName}");

                                output.AppendLine(
                                    $"Target Name      : {directory.TargetName}");

                                output.AppendLine(
                                    $"Source Short Name: {directory.SourceShortName}");

                                output.AppendLine(
                                    $"Source Long Name : {directory.SourceLongName}");

                                output.AppendLine(
                                    $"Source Name      : {directory.SourceName}");

                                output.AppendLine(
                                    $"Target Is Parent : {directory.IsTargetParentDirectory}");

                                output.AppendLine(
                                    $"Source Is Parent : {directory.IsSourceParentDirectory}");
                            }

                            output.AppendLine(
                                $"Parse Reason     : {directory.DefaultDirAnalysisReason}");

                            // 디렉터리 계층 구조 분석 결과 출력
                            output.AppendLine(
                                $"Hierarchy Status: {directory.HierarchyStatus}");

                            if (directory.HierarchyStatus == "RESOLVED")
                            {
                                output.AppendLine(
                                    $"Hierarchy Path  : {directory.HierarchyPath}");

                                output.AppendLine(
                                    $"Hierarchy Depth : {directory.HierarchyDepth}");
                            }

                            output.AppendLine(
                                $"Hierarchy Reason: {directory.HierarchyAnalysisReason}");

                            // 예상 설치 경로 해석 결과 출력
                            output.AppendLine(
                                $"Target Path Status: {directory.TargetPathStatus}");

                            output.AppendLine(
                                $"Estimated Target Path: " +
                                $"{(string.IsNullOrEmpty(directory.EstimatedTargetPath)
                                    ? "(not resolved)"
                                    : directory.EstimatedTargetPath)}");

                            output.AppendLine(
                                $"Runtime Path Verification Required: " +
                                $"{directory.RuntimePathVerificationRequired}");

                            output.AppendLine(
                                $"Target Path Reason: {directory.TargetPathAnalysisReason}");

                            output.AppendLine(
                                "----------------------------------------");
                        }
                    }
                }
                catch (Exception ex)
                {
                    // 불완전한 Directory 분석 결과 사용 방지
                    directories = null;

                    // Directory 분석 실패와 기존 CustomAction 분석을 구분
                    output.AppendLine("Table Status: ERROR");
                    output.AppendLine($"Reason: {ex.Message}");

                    output.AppendLine(
                        "Note: Directory analysis is incomplete.");

                    output.AppendLine(
                        "Note: CustomAction analysis will continue.");
                }

                // 정적 디렉터리 분석의 한계 명시
                output.AppendLine(
                    "Note: Directory table entries do not confirm " +
                    "actual runtime installation paths.");

                output.AppendLine();

                // MSI Component 및 File 분석 결과 저장
                List<MsiComponentInfo>? components = null;
                List<MsiFileInfo>? files = null;

                string componentTableStatus = "NOT ANALYZED";
                string fileTableStatus = "NOT ANALYZED";

                string componentAnalysisError = "";
                string fileAnalysisError = "";

                // MSI Component 테이블 분석
                try
                {
                    bool hasComponentTable =
                        MsiDatabaseReader.TableExists(
                            database, "Component");

                    if (!hasComponentTable)
                    {
                        components =
                            new List<MsiComponentInfo>();

                        componentTableStatus =
                            "NOT PRESENT";
                    }
                    else
                    {
                        // 기존 Directory 분석 결과 재사용
                        components =
                            MsiComponentAnalyzer.Read(
                                database,
                                directories);

                        componentTableStatus =
                            components.Count > 0
                                ? "PRESENT"
                                : "EMPTY";

                        // Directory 분석 실패에 따른 제한 사항 기록
                        if (components.Count > 0 &&
                            directories == null)
                        {
                            reportLimitations +=
                                "- Directory 분석 오류로 Component 참조 및 경로 분석을 완료하지 못했습니다." +
                                Environment.NewLine;
                        }
                    }
                }
                catch (Exception ex)
                {
                    // 분석 실패와 테이블 미존재 구분
                    components = null;

                    componentTableStatus = "ERROR";
                    componentAnalysisError = ex.Message;

                    reportLimitations +=
                        "- Component 분석 오류: " +
                        ex.Message +
                        Environment.NewLine;
                }

                // MSI File 테이블 분석
                try
                {
                    bool hasFileTable =
                        MsiDatabaseReader.TableExists(
                            database, "File");

                    if (!hasFileTable)
                    {
                        files = new List<MsiFileInfo>();

                        fileTableStatus = "NOT PRESENT";

                        // File 테이블이 없어도 KeyPath 참조 검사
                        MsiComponentKeyPathAnalyzer.Analyze(
                            components,
                            files);
                    }
                    else
                    {
                        // 기존 Component 분석 결과 재사용
                        // FileName, Attributes, 참조 관계 및 경로 분석
                        // Component FILE KeyPath 참조 검증 포함
                        files =
                            MsiFileAnalyzer.Read(
                                database,
                                components);

                        fileTableStatus =
                            files.Count > 0
                                ? "PRESENT"
                                : "EMPTY";
                    }

                    // Component 분석 실패에 따른 제한 사항 기록
                    if (files.Count > 0 &&
                        components == null)
                    {
                        reportLimitations +=
                            "- Component 분석 오류로 File 참조 관계 및 예상 설치 경로 분석을 완료하지 못했습니다." +
                            Environment.NewLine;
                    }
                }
                catch (Exception ex)
                {
                    // File 분석 실패 상태 기록
                    files = null;

                    fileTableStatus = "ERROR";
                    fileAnalysisError = ex.Message;

                    // 미완료 KeyPath 참조 검증 결과 초기화
                    MsiComponentKeyPathAnalyzer.Analyze(
                        components,
                        null);

                    reportLimitations +=
                        "- File 분석 오류: " +
                        ex.Message +
                        Environment.NewLine;
                }

                // KeyPath 참조 검증 완료 후 Component 결과 출력
                output.AppendLine(
                    "========== MSI COMPONENT ANALYSIS ==========");

                output.AppendLine(
                    $"Table Status: {componentTableStatus}");

                if (components != null)
                {
                    output.AppendLine(
                        $"Total Components: {components.Count}");

                    output.AppendLine();

                    foreach (MsiComponentInfo component in components)
                    {
                        MsiComponentResultFormatter.Append(
                            output,
                            component);
                    }
                }
                else
                {
                    output.AppendLine(
                        "Total Components: UNKNOWN");

                    output.AppendLine(
                        $"Reason: {componentAnalysisError}");

                    output.AppendLine(
                        "Note: Component analysis is incomplete.");

                    output.AppendLine(
                        "Note: CustomAction analysis will continue.");
                }

                // 정적 Component 분석의 한계 명시
                output.AppendLine(
                    "Note: Component analysis does not confirm " +
                    "actual installation or runtime paths.");

                output.AppendLine(
                    "Note: FILE KeyPath reference verification " +
                    "confirms MSI table relationships only.");

                output.AppendLine(
                    "Note: Referenced resource existence on the " +
                    "actual file system is not verified.");

                output.AppendLine(
                    "Note: Component attributes do not independently " +
                    "confirm security vulnerabilities.");

                reportLimitations +=
                    "- Component 분석은 정적 테이블 분석이며 FILE KeyPath 참조 검증은 " +
                    "MSI 내부 참조 관계만 확인합니다. 실제 설치 여부 및 리소스 존재는 검증하지 않습니다." +
                    Environment.NewLine;

                output.AppendLine();

                // MSI File 분석 결과 출력
                output.AppendLine(
                    "========== MSI FILE ANALYSIS ==========");

                output.AppendLine(
                    $"Table Status: {fileTableStatus}");

                if (files != null)
                {
                    output.AppendLine(
                        $"Total Files: {files.Count}");

                    output.AppendLine();

                    foreach (MsiFileInfo file in files)
                    {
                        MsiFileResultFormatter.Append(
                            output,
                            file);
                    }
                }
                else
                {
                    output.AppendLine(
                        "Total Files: UNKNOWN");

                    output.AppendLine(
                        $"Reason: {fileAnalysisError}");

                    output.AppendLine(
                        "Note: File analysis is incomplete.");

                    output.AppendLine(
                        "Note: CustomAction analysis will continue.");
                }

                // 정적 File 분석의 한계 명시
                output.AppendLine(
                    "Note: Estimated file paths do not confirm " +
                    "actual runtime installation paths.");

                output.AppendLine(
                    "Note: File attributes do not confirm " +
                    "actual ACL permissions or file integrity.");

                output.AppendLine(
                    "Note: Compression flags do not independently " +
                    "confirm actual file compression.");

                output.AppendLine(
                    "Note: File table analysis does not independently " +
                    "confirm security vulnerabilities.");

                reportLimitations +=
                    "- File 분석은 정적 테이블 분석이며 예상 설치 파일 경로, " +
                    "실제 파일 존재 여부, 무결성 및 실행 시점 경로는 별도 검증이 필요합니다." +
                    Environment.NewLine;

                reportLimitations +=
                    "- File Attributes는 MSI에 정의된 속성이며 실제 ACL 권한, " +
                    "압축 상태 및 체크섬 검증 성공을 의미하지 않습니다." +
                    Environment.NewLine;

                output.AppendLine();

                // CustomAction 테이블 존재 여부 및 상태 확인
                int tableStatus =
                    MsiDatabaseReader.GetTableStatus(
                        database, "CustomAction");

                bool hasCustomActionTable =
                    tableStatus == 0 || tableStatus == 1;

                output.AppendLine(
                    $"CustomAction table status: {tableStatus}");

                // 개별 CustomAction 분석 결과 저장
                var analysisResults = new List<AnalysisResult>();

                // 확인된 CustomAction 목록의 분석 범위
                int integratedExpectedActionCount = 0;
                bool integratedInventoryRead = tableStatus == 2;
                var dynamicEvidence = new List<DynamicEvidenceInfo>();
                var detailedAclResults =
                    new List<CustomActionAclAnalysisResult>();

                bool canaryVerified = false;
                bool verificationAccessRestricted = false;
                bool verificationError = false;

                CanaryVerificationResult? canaryEvidence = null;

                string correlationStatus = "NOT ATTEMPTED";

                // 첫 번째 CustomAction의 GUI 표시 여부
                bool isFirstAction = true;

                if (hasCustomActionTable)
                {
                    // 별도 분석 모듈을 이용하여 CustomAction 정보 추출
                    List<CustomActionInfo> actions =
                        CustomActionAnalyzer.Read(database);

                    integratedExpectedActionCount = actions.Count;
                    integratedInventoryRead = true;

                    
                    foreach (CustomActionInfo item in actions)
                    {
                        string action = item.Action;
                        int type = item.Type;
                        string source = item.Source;
                        string target = item.Target;

                        // CustomAction 실행 유형 자동 분류
                        CustomActionClassification classification =
                            CustomActionClassifier.Classify(item);

                        // 신규 통합 경로 분석 결과
                        CustomActionTargetInfo? pathTarget = null;

                        try
                        {
                            pathTarget =
                                CustomActionPathAnalyzer.Analyze(
                                    item,
                                    properties,
                                    directories,
                                    files,
                                    components);
                        }
                        catch (Exception ex)
                        {
                            output.AppendLine(
                                "CustomAction Path Analysis: ERROR");

                            output.AppendLine(
                                $"Error Type: {ex.GetType().Name}");

                            reportLimitations +=
                                $"- {action}: 통합 경로 분석을 완료하지 못했습니다." +
                                Environment.NewLine;
                        }

                        // 잘못된 실행 모드 조합은 별도 검토 대상으로 처리
                        if (!classification.IsExecutionModeValid)
                        {
                            output.AppendLine(
                                "Execution Mode Assessment: REVIEW REQUIRED");

                            output.AppendLine(
                                "Reason: Invalid execution mode flag combination.");
                        }

                        // 실행 모드 분석 결과를 이용한 고권한 실행 후보 판정
                        bool elevatedCandidate =
                            classification.IsElevatedCandidate;

                        if (isFirstAction)
                        {
                            actionNameValue.Text = action;

                            actionTypeValue.Text =
                                classification.OriginalType.ToString();

                            actionBaseTypeValue.Text =
                                classification.BaseType.ToString();

                            actionKindValue.Text =
                                classification.Kind.ToString();

                            executionValue.Text =
                                classification.ExecutionMode.ToString();

                            impersonationValue.Text =
                                classification.NoImpersonate
                                    ? "NoImpersonate"
                                    : "Impersonate";
                        }

                        // 모든 CustomAction 기본 정보 출력
                        output.AppendLine();
                        output.AppendLine("========== CUSTOMACTION CLASSIFICATION ==========");
                        output.AppendLine($"Action: {action}");
                        output.AppendLine($"Original Type: {classification.OriginalType}");
                        output.AppendLine($"Base Type: {classification.BaseType}");
                        output.AppendLine($"Execution Type: {classification.Kind}");
                        output.AppendLine($"Description: {classification.Description}");
                        output.AppendLine($"Source: {source}");
                        output.AppendLine($"Source Description: {classification.SourceDescription}");
                        // 민감 참조가 있거나 분석에 실패한 경우 원본 출력 제한
                        bool displayOriginalTarget =
                            pathTarget?.PathAnalysis != null &&
                            !pathTarget.PathAnalysis.ContainsSensitiveReference &&
                            !pathTarget.IsFormattedTarget &&
                            pathTarget.TargetKind != CustomActionTargetKind.InlineScript;

                        output.AppendLine(
                            $"Target: {(displayOriginalTarget
                                ? target
                                : "(not displayed)")}");
                        output.AppendLine($"Target Description: {classification.TargetDescription}");
                        output.AppendLine($"Condition: {item.Condition}");

                        
                        output.AppendLine();
                        // 신규 경로 분석 결과를 상세 로그 및 보고서에 연결
                        if (pathTarget != null)
                        {
                            try
                            {
                                CustomActionPathResultFormatter.Append(
                                    output,
                                    pathTarget);

                                if (pathTarget.PathAnalysis != null)
                                {
                                    foreach (string limitation in
                                        pathTarget.PathAnalysis.Limitations)
                                    {
                                        reportLimitations +=
                                            $"- {action}: {limitation}" +
                                            Environment.NewLine;
                                    }
                                }
                            }
                            catch (Exception ex)
                            {
                                output.AppendLine(
                                    "Path Result Formatting: ERROR");

                                output.AppendLine(
                                    $"Error Type: {ex.GetType().Name}");

                                reportLimitations +=
                                    $"- {action}: 경로 분석 결과 출력 실패." +
                                    Environment.NewLine;
                            }
                        }
                        else
                        {
                            output.AppendLine(
                                "========== CUSTOM ACTION PATH ANALYSIS ==========");

                            output.AppendLine("Status: ERROR");

                            output.AppendLine(
                                "Note: Existing risk analysis will continue.");
                        }

                        output.AppendLine();

                        output.AppendLine("[EXECUTION SEQUENCE ANALYSIS]");

                        if (item.SequenceEntries.Count > 0)
                        {
                            foreach (var sequence in item.SequenceEntries)
                            {
                                output.AppendLine(
                                    $"Sequence Table : {sequence.TableName}");

                                output.AppendLine(
                                    $"Condition      : {sequence.Condition}");

                                output.AppendLine(
                                    $"Sequence       : {sequence.Sequence}");

                                // 실행 조건 분석 수행
                                CustomActionConditionResult conditionResult =
                                    CustomActionConditionAnalyzer.Analyze(
                                        sequence.Condition);

                                output.AppendLine();
                                output.AppendLine("[CONDITION ANALYSIS]");

                                output.AppendLine(
                                    $"Condition Kind : {conditionResult.Kind}");

                                output.AppendLine(
                                    $"Description    : {conditionResult.Description}");

                                output.AppendLine(
                                    $"Runtime Evaluation Required : " +
                                    $"{conditionResult.RequiresRuntimeEvaluation}");

                                // 조건 분석의 한계 명시
                                output.AppendLine(
                                    "Note: Static condition analysis does not confirm actual execution.");

                                output.AppendLine(new string('-', 40));
                            }
                        }
                        else
                        {
                            output.AppendLine(
                                "Sequence Information: NOT FOUND");

                            output.AppendLine(
                                "Condition Analysis: UNKNOWN");
                        }

                        output.AppendLine();
                        output.AppendLine("[EXECUTION MODE ANALYSIS]");

                        output.AppendLine(
                            $"Execution Mode : {classification.ExecutionMode}");

                        output.AppendLine(
                            $"Description    : {classification.ExecutionModeDescription}");

                        output.AppendLine(
                            $"InScript       : {classification.IsInScript}");

                        output.AppendLine(
                            $"Deferred       : " +
                            $"{classification.ExecutionMode == CustomActionExecutionMode.Deferred}");

                        output.AppendLine(
                            $"Mode Valid     : {classification.IsExecutionModeValid}");

                        output.AppendLine(
                            "Note: Execution mode classification does not confirm actual execution.");
                        output.AppendLine($"NoImpersonate: {classification.NoImpersonate}");
                        output.AppendLine($"64-bit Script: {classification.Is64BitScript}");
                        output.AppendLine($"Elevated Candidate: {elevatedCandidate}");

                        
                        if (!classification.IsExecutionModeValid)
                        {
                            // 잘못된 실행 모드 조합 저장
                            var analysis = new AnalysisResult
                            {
                                ActionName = action,
                                ActionType = type,
                                ActionKind = classification.Kind,
                                ExecutionMode = classification.ExecutionMode,
                                IsExecutionModeValid = false,
                                AnalysisStatus = ActionAnalysisStatus.Invalid,
                                AnalysisStatusReason =
                                    "잘못된 실행 모드 플래그 조합입니다.",
                                Risk = RiskStatus.ReviewRequired
                            };

                            analysisResults.Add(analysis);

                            output.AppendLine("Analysis Status: Invalid");
                            output.AppendLine($"Reason: {analysis.AnalysisStatusReason}");

                            reportLimitations +=
                                $"- {action}: {analysis.AnalysisStatusReason}" +
                                Environment.NewLine;
                        }
                        else if (!elevatedCandidate)
                        {
                            // 현재 위험 분석 규칙의 적용 대상이 아닌 경우
                            var analysis = new AnalysisResult
                            {
                                ActionName = action,
                                ActionType = type,
                                ActionKind = classification.Kind,
                                ExecutionMode = classification.ExecutionMode,
                                IsExecutionModeValid = true,
                                AnalysisStatus = ActionAnalysisStatus.NotApplicable,
                                AnalysisStatusReason =
                                    "현재 고권한 실행 후보 분석 규칙의 적용 대상이 아닙니다."
                            };

                            analysisResults.Add(analysis);

                            output.AppendLine("Analysis Status: NotApplicable");
                            output.AppendLine($"Reason: {analysis.AnalysisStatusReason}");
                        }

                        // 고권한 실행 후보인 경우 기존 분석 엔진 실행
                        else
                        {
                            bool supportedPath =
                                classification.BaseType == 34 &&
                                classification.Kind == CustomActionKind.Exe &&
                                target.Contains(
                                    "-File",
                                    StringComparison.OrdinalIgnoreCase);

                            output.AppendLine();

                            output.AppendLine(
                                "[ACL ANALYSIS LINKAGE]");

                            output.AppendLine(
                                $"Existing ACL Rule Applicable: {supportedPath}");

                            output.AppendLine(
                                $"Static Path Status: {pathTarget?.PathAnalysis?.StatusText ?? "NOT ANALYZED"}");

                            output.AppendLine(
                                "Estimated Path Used For Legacy Risk Verdict: False");

                            output.AppendLine(
                                "Detailed ACL Candidate Inspection: ENABLED");

                            output.AppendLine(
                                "Note: Existing ACL rules remain unchanged.");

                            output.AppendLine(
                                "Note: Detailed ACL evidence does not change the existing risk verdict.");

                            // 기존 위험 판정에서 지원하지 않는 경로는
                            // 신규 ACL 분석 근거만 수집하고 위험 집계에는 추가하지 않음
                            if (!supportedPath)
                            {
                                output.AppendLine();
                                output.AppendLine(
                                    "[DETAILED ACL LINKAGE]");

                                output.AppendLine(
                                    "Legacy Risk Analysis Applicable: False");

                                if (pathTarget == null)
                                {
                                    output.AppendLine(
                                        "Detailed ACL Analysis Attempted: False");

                                    output.AppendLine(
                                        "Reason: 통합 경로 분석 정보가 없습니다.");

                                    output.AppendLine(
                                        CustomActionAclResultFormatter.Format(null));
                                }
                                else
                                {
                                    try
                                    {
                                        var detailedAcl =
                                            CustomActionAclAnalyzer.Analyze(
                                                pathTarget,
                                                classification.IsElevatedCandidate);

                                        detailedAclResults.Add(detailedAcl);

                                        output.AppendLine(
                                            "Detailed ACL Analysis Attempted: True");

                                        output.AppendLine(
                                            "Legacy Risk Verdict Changed: False");

                                        output.AppendLine(
                                            CustomActionAclResultFormatter.Format(
                                                detailedAcl));
                                    }
                                    catch (Exception ex)
                                    {
                                        output.AppendLine(
                                            "Detailed ACL Output: ERROR");

                                        output.AppendLine(
                                            $"Error Type: {ex.GetType().Name}");
                                    }
                                }
                            }

                            if (supportedPath)
                            {
                                AnalysisResult analysis =
                                    RiskAnalyzer.AnalyzeWithDetailedAcl(
                                        dialog.FileName,
                                        product,
                                        version,
                                        item,
                                        pathTarget);

                                // 개별 위험 분석 결과 저장
                                analysisResults.Add(analysis);

                                if (analysis.DetailedAclResult != null)
                                {
                                    detailedAclResults.Add(
                                        analysis.DetailedAclResult);
                                }

                                // 기존 위험 판정과 신규 ACL 분석 근거 연결 상태 출력
                                output.AppendLine();
                                output.AppendLine(
                                    "[DETAILED ACL LINKAGE]");

                                output.AppendLine(
                                    "Legacy Risk Analysis Applicable: True");

                                output.AppendLine(
                                    $"Detailed ACL Analysis Attempted: {analysis.DetailedAclAnalysisAttempted}");

                                output.AppendLine(
                                    $"Detailed ACL Evidence Linked: {analysis.DetailedAclEvidenceLinked}");

                                output.AppendLine(
                                    $"Detailed ACL Link Reason: {analysis.DetailedAclLinkReason}");

                                // 신규 출력 오류가 기존 위험 분석에 영향을 주지 않도록 처리
                                try
                                {
                                    output.AppendLine(
                                        CustomActionAclResultFormatter.Format(
                                            analysis.DetailedAclResult));
                                }
                                catch (Exception ex)
                                {
                                    output.AppendLine(
                                        "Detailed ACL Output: ERROR");

                                    output.AppendLine(
                                        $"Error Type: {ex.GetType().Name}");
                                }

                                // 개별 CustomAction의 위험 분석 결과 출력
                                output.AppendLine();
                                output.AppendLine(
                                    "========== STRUCTURED ANALYSIS RESULT ==========");

                                output.AppendLine($"Analysis Status      : {analysis.AnalysisStatus}");
                                output.AppendLine($"Analysis Reason      : {analysis.AnalysisStatusReason}");

                                output.AppendLine(
                                    $"Path Analysis        : {(analysis.PathAnalysisSupported ? "SUPPORTED" : "NOT SUPPORTED")}");

                                if (!string.IsNullOrWhiteSpace(
                                    analysis.AnalysisLimitation))
                                {
                                    output.AppendLine(
                                        $"Analysis Limitation  : {analysis.AnalysisLimitation}");

                                    reportLimitations +=
                                        $"- {analysis.ActionName}: {analysis.AnalysisLimitation}" +
                                        Environment.NewLine;
                                }

                                output.AppendLine($"ACL Status           : {analysis.Acl}");
                                output.AppendLine($"ACL Based Risk       : {analysis.AclBasedRisk}");
                                output.AppendLine($"Final Risk           : {analysis.Risk}");
                                output.AppendLine($"Action Verification  : {analysis.Verification}");

                                output.AppendLine();
                                output.AppendLine(analysis.Evidence);

                                // 기존 Canary 검증 유지
                                if (analysis.Risk == RiskStatus.Potential ||
                                    analysis.Risk == RiskStatus.ReviewRequired)
                                {
                                    string evidencePath =
                                        @"C:\ProgramData\MSI-Security-Lab\CanaryEvidence\execution.json";

                                    string installLogPath = Path.Combine(
                                        Path.GetDirectoryName(dialog.FileName) ?? "",
                                        "canary-install-verification.log");

                                    CanaryVerificationResult verification =
                                        CanaryVerifier.Verify(
                                            dialog.FileName,
                                            target,
                                            evidencePath,
                                            installLogPath);

                                    dynamicEvidence.Add(
                                        DynamicEvidenceAdapter.FromCanary(
                                            verification,
                                            TimeZoneInfo.Local));

                                    // 성공 여부와 관계없이 실행 검증 결과 출력
                                    output.AppendLine();
                                    output.AppendLine("[CANARY LAB VERIFICATION]");
                                    output.AppendLine(
                                        $"Status: {(verification.Verified
                                            ? "HISTORICAL EXECUTION VERIFIED"
                                            : verification.Status)}");

                                    output.AppendLine($"Reason: {verification.Reason}");

                                    if (verification.Verified)
                                    {
                                        canaryVerified = true;
                                        canaryEvidence = verification;

                                        output.AppendLine(
                                            $"Execution User: {verification.ExecutionUser}");

                                        output.AppendLine(
                                            $"Execution Time: {verification.ExecutionTime}");

                                        output.AppendLine(
                                            $"Script Path: {verification.ScriptPath}");
                                    }
                                    else
                                    {
                                        // 검증 실패 유형을 종합 상태에 반영
                                        if (verification.Status == "ACCESS RESTRICTED")
                                            verificationAccessRestricted = true;

                                        if (verification.Status == "VERIFICATION ERROR")
                                            verificationError = true;

                                        // 실제 검증 과정에서 확인된 제한 사항 저장
                                        reportLimitations +=
                                            $"- {action}: {verification.Status} - " +
                                            verification.Reason +
                                            Environment.NewLine;
                                    }
                                }
                            }
                            else
                            {
                                // 현재 ACL 분석기가 지원하지 않는 실행 유형
                                string limitation =
                                    classification.Kind switch
                                    {
                                        CustomActionKind.Dll =>
                                            "DLL CustomAction의 실제 파일 경로 및 Binary/File 테이블 분석은 아직 지원하지 않습니다.",

                                        CustomActionKind.Exe =>
                                            "일반 EXE CustomAction의 실행 경로 분석은 아직 지원하지 않습니다.",

                                        CustomActionKind.JScript =>
                                            "JScript CustomAction의 스크립트 및 실행 경로 분석은 아직 지원하지 않습니다.",

                                        CustomActionKind.VBScript =>
                                            "VBScript CustomAction의 스크립트 및 실행 경로 분석은 아직 지원하지 않습니다.",

                                        _ =>
                                            "현재 분석 엔진에서 해당 CustomAction의 ACL 경로 분석을 지원하지 않습니다."
                                    };

                                // 미지원 CustomAction 분석 결과 저장
                                var analysis = new AnalysisResult
                                {
                                    ActionName = action,
                                    ActionType = type,
                                    ActionKind = classification.Kind,
                                    ExecutionMode = classification.ExecutionMode,
                                    IsExecutionModeValid = classification.IsExecutionModeValid,
                                    IsElevatedCandidate = elevatedCandidate,

                                    AnalysisStatus = ActionAnalysisStatus.Unsupported,
                                    AnalysisStatusReason = limitation,
                                    AnalysisLimitation = limitation,

                                    PathAnalysisSupported = false,
                                    Risk = RiskStatus.ReviewRequired,
                                    Acl = AclStatus.Unknown
                                };

                                analysisResults.Add(analysis);

                                output.AppendLine("Analysis Status: Unsupported");

                                output.AppendLine();
                                output.AppendLine(
                                    "========== ANALYSIS LIMITATION ==========");

                                output.AppendLine(
                                    "Path Analysis: NOT SUPPORTED");

                                output.AppendLine(
                                    $"Reason: {limitation}");

                                reportLimitations +=
                                    $"- {action}: {limitation}" +
                                    Environment.NewLine;
                            }
                        }

                        output.AppendLine(new string('-', 65));
                        // 첫 번째 CustomAction 표시 완료
                        isFirstAction = false;
                    }

                }
                else
                {
                    output.AppendLine(
                        "CustomAction table: NOT PRESENT");

                    output.AppendLine(
                        "No CustomAction entries to analyze.");

                    output.AppendLine();
                }
     
                // 전체 CustomAction 분석 결과 집계
                AnalysisSummary analysisSummary =
                    AnalysisSummary.Create(analysisResults);

                // 기존 위험 판정과 독립적으로 세부 ACL 통계 생성
                string detailedAclSummary =
                    DetailedAclSummary.Format(
                        detailedAclResults,
                        analysisSummary.TotalActions);

                output.AppendLine();
                output.AppendLine(detailedAclSummary);

                // 공통 분석 제한 사항을 보고서에도 반영
                reportLimitations +=
                    Environment.NewLine +
                    DetailedAclSummary.GetLimitations() +
                    Environment.NewLine;

                // 집계 결과를 기반으로 종합 위험 등급 표시
                riskValue.Text = analysisSummary.OverallRisk;

                riskValue.ForeColor =
                    analysisSummary.OverallRisk == "NOT DETECTED"
                        ? TextMuted
                        : Warning;

                // 전체 ACL 분석 결과 표시
                writableValue.Text = analysisSummary.OverallAcl;

                writableValue.ForeColor =
                    analysisSummary.OverallAcl == "DETECTED" ||
                    analysisSummary.OverallAcl == "UNKNOWN"
                        ? Warning
                        : TextMuted;

                // 실행 검증 상태를 위험 판정과 독립적으로 집계
                verificationValue.Text = canaryVerified
                    ? "HISTORICAL VERIFIED"
                    : verificationAccessRestricted
                        ? "ACCESS RESTRICTED"
                        : verificationError
                            ? "VERIFICATION ERROR"
                            : "NOT VERIFIED";

                // 실행 검증 상태별 색상 지정
                verificationValue.ForeColor = verificationValue.Text switch
                {
                    "HISTORICAL VERIFIED" => Accent,
                    "ACCESS RESTRICTED" => Warning,
                    "VERIFICATION ERROR" => Color.FromArgb(248, 113, 113),
                    _ => TextMuted
                };

                
                // 종합 분석 결과에 따른 위험 설명 생성
                reasonValue.Text = analysisSummary.OverallRisk switch
                {
                    "POTENTIAL" =>
                        "현재 분석 규칙에서 잠재적인 위험 조건이 탐지되었습니다.",

                    "REVIEW REQUIRED" =>
                        "일부 CustomAction에 대한 추가 보안 검토가 필요합니다.",

                    _ =>
                        "현재 지원하는 분석 규칙에서 위험 조건이 탐지되지 않았습니다."
                };

                // 분석 미완료 항목 안내
                if (analysisSummary.IncompleteActions > 0)
                {
                    reasonValue.Text +=
                        $" 분석 미완료 항목: {analysisSummary.IncompleteActions}개.";
                }

                // 과거 실행 검증 결과는 위험 판정과 별도로 표시
                if (canaryVerified)
                {
                    reasonValue.Text +=
                        " 과거 관리자 승인 설치에서 SYSTEM 실행 이력이 확인되었습니다.";
                }

                // 기존 Canary 검증이 성공한 경우에만 추가 증거 연계를 수행
                if (canaryEvidence != null && canaryEvidence.Verified)
                {
                    output.AppendLine();
                    output.AppendLine("========== EVIDENCE CORRELATION ==========");

                    try
                    {
                        // 현재 MSI와 동일한 폴더에 있는 검증 로그 사용
                        string installLogPath = Path.Combine(
                            Path.GetDirectoryName(dialog.FileName) ?? "",
                            "canary-install-verification.log");

                        // MSI 로그와 Sysmon 실행 이벤트 분석
                        MsiLogResult msiLog =
                            MsiLogAnalyzer.Analyze(installLogPath);

                        dynamicEvidence.Add(
                            DynamicEvidenceAdapter.FromMsiLog(msiLog));

                        // Canary 실행 시각을 기준으로 과거 Sysmon 이벤트 검색
                        DateTime canaryTime = DateTime.Parse(
                            canaryEvidence.ExecutionTime,
                            System.Globalization.CultureInfo.InvariantCulture);

                        var sysmonEvents =
                            SysmonAnalyzer.GetEventsAround(canaryTime, 5);

                        // 구조화된 Sysmon 증거는 기존 검증과 별도로 수집
                        try
                        {
                            var center = new DateTimeOffset(canaryTime)
                                .ToUniversalTime();

                            var options = new SysmonCollectionOptions
                            {
                                StartTimeUtc = center.AddMinutes(-5),
                                EndTimeUtc = center.AddMinutes(5),
                                MaxEvents = 2000
                            };

                            options.EventIds.Clear();
                            options.EventIds.Add(1);

                            var collection =
                                SysmonEventCollector.Collect(options);

                            dynamicEvidence.AddRange(
                                DynamicEvidenceAdapter.FromSysmonEvents(
                                    collection));
                        }
                        catch (Exception)
                        {
                            dynamicEvidence.Add(
                                DynamicEvidenceAdapter.FromSysmonCollection(null));

                            reportLimitations +=
                                "- 구조화된 Sysmon 증거 수집 실패." +
                                Environment.NewLine;
                        }

                        // 세 가지 증거의 연관성 분석
                        EvidenceCorrelationResult correlation =
                            EvidenceCorrelationAnalyzer.Analyze(
                                canaryEvidence,
                                msiLog,
                                sysmonEvents);

                        // 증거 연계 분석 결과를 별도로 저장
                        correlationStatus = correlation.Status;

                        output.AppendLine($"Status: {correlation.Status}");
                        output.AppendLine($"Reason: {correlation.Reason}");

                        foreach (string evidence in correlation.Evidence)
                        {
                            output.AppendLine($"- {evidence}");
                        }
                    }
                    catch (Exception ex) when (
                        ex is UnauthorizedAccessException ||
                        ex is System.Security.SecurityException ||
                        ex.HResult == unchecked((int)0x80070005))
                    {
                        // 증거 조회 권한 부족은 일반 검증 실패와 구분
                        correlationStatus = "ACCESS RESTRICTED";

                        output.AppendLine($"Status: {correlationStatus}");
                        output.AppendLine(
                            "Reason: 실행 증거 조회 권한이 부족합니다.");

                        output.AppendLine($"Detail: {ex.Message}");

                        reportLimitations +=
                            "- 증거 연계 분석 접근 제한: " +
                            ex.Message +
                            Environment.NewLine;
                    }
                    catch (Exception ex)
                    {
                        // 추가 증거 분석 오류가 기존 위험 판정에 영향을 주지 않도록 처리
                        correlationStatus = "VERIFICATION ERROR";

                        output.AppendLine($"Status: {correlationStatus}");
                        output.AppendLine(
                            "추가 증거 분석을 완료하지 못했습니다: " +
                            ex.Message);

                        reportLimitations +=
                            "- 증거 연계 분석 오류: " +
                            ex.Message +
                            Environment.NewLine;
                    }

                    output.AppendLine(
                        "※ 시간상 일치는 권한상승 악용 성공의 증거가 아닙니다.");
                    output.AppendLine();
                }

                // 기존 위험 판정과 독립적으로 통합 증거 분석 수행
                string dynamicSummary = "NotAnalyzed";

                try
                {
                    foreach (var item in analysisResults)
                    {
                        dynamicEvidence.Add(
                            DynamicEvidenceAdapter.FromStaticAnalysis(item));

                        dynamicEvidence.Add(
                            DynamicEvidenceAdapter.FromEffectiveAccess(
                                item.EffectiveAccess,
                                item.FilePath,
                                item.ActionName));

                        if (item.DetailedAclResult != null)
                        {
                            foreach (var acl in item.DetailedAclResult.Targets)
                            {
                                dynamicEvidence.Add(
                                    DynamicEvidenceAdapter.FromAclTarget(
                                        acl,
                                        item.FilePath,
                                        item.ActionName));
                            }
                        }
                    }

                    // 과거 실행 증거가 없으면 미수집 상태를 명시
                    if (canaryEvidence == null || !canaryEvidence.Verified)
                    {
                        dynamicEvidence.Add(
                            DynamicEvidenceAdapter.FromMsiLog(null));

                        dynamicEvidence.Add(
                            DynamicEvidenceAdapter.FromSysmonCollection(null));
                    }

                    var integrated =
                        DynamicEvidenceAnalysisEngine.Analyze(
                            dynamicEvidence);

                    // 새로운 MSI 분석에는 이전 무결성 결과를 재사용하지 않음
                    latestDynamicEvidence = integrated;
                    latestIntegrityReport = "";

                    dynamicSummary =
                        DynamicEvidenceResultFormatter.FormatSummary(
                            integrated);

                    output.AppendLine();
                    output.AppendLine(
                        DynamicEvidenceResultFormatter.Format(integrated));

                    foreach (string limitation in integrated.Limitations)
                    {
                        reportLimitations +=
                            "- " + limitation + Environment.NewLine;
                    }
                }
                catch (Exception ex)
                {
                    dynamicSummary = "AnalysisError";

                    output.AppendLine();
                    output.AppendLine("========== DYNAMIC EVIDENCE ANALYSIS ==========");
                    output.AppendLine("Status: AnalysisError");
                    output.AppendLine("Error Type: " + ex.GetType().Name);

                    reportLimitations +=
                        "- 통합 증거 분석을 완료하지 못했습니다." +
                        Environment.NewLine;
                }

                // 전체 CustomAction 분석 통계 출력
                output.AppendLine();
                output.AppendLine(analysisSummary.ToDisplayText());

                // GUI와 상세 로그의 최종 검증 상태 일치
                output.AppendLine(
                    $"Verification: {verificationValue.Text}");

                output.AppendLine(
                    $"Evidence Correlation: {correlationStatus}");
                resultBox.Text = output.ToString();
                

                // 분석 완료 시점의 종합 결과 저장
                var summary = new StringBuilder();

                summary.AppendLine(
                    $"Analysis Time : {DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}");

                summary.AppendLine(
                    $"MSI File      : {dialog.FileName}");

                summary.AppendLine(
                    $"Product Name  : {product}");

                summary.AppendLine(
                    $"Version       : {version}");

                summary.AppendLine(
                    $"Manufacturer  : {manufacturer}");

                // 보고서에 실제 분석 수행 통계 반영
                summary.AppendLine();
                summary.AppendLine(analysisSummary.ToDisplayText());
                summary.AppendLine();
                summary.AppendLine(detailedAclSummary);

                summary.AppendLine();
                summary.AppendLine(
                    $"Verification  : {verificationValue.Text}");

                // 보고서에 증거 연계 분석 상태 별도 표시
                summary.AppendLine(
                    $"Evidence Correlation : {correlationStatus}");

                summary.AppendLine();
                summary.AppendLine("[Risk Explanation]");
                summary.AppendLine(reasonValue.Text);

                summary.AppendLine();
                summary.AppendLine("[Dynamic Evidence Summary]");
                summary.AppendLine(dynamicSummary);

                // 기존 분석 증거를 재사용하여 통합 위험 판정 수행
                // 신규 판정 실패가 기존 분석 결과를 변경하지 않도록 분리
                try
                {
                    bool inventoryComplete =
                        integratedInventoryRead &&
                        integratedExpectedActionCount ==
                            analysisResults.Count;

                    var integratedResult =
                        IntegratedRiskAnalysisEngine.Analyze(
                            dialog.FileName,
                            product,
                            version,
                            GetProperty(database, "ProductCode"),
                            analysisResults,
                            inventoryComplete,
                            latestDynamicEvidence);

                    string integratedSummary =
                        IntegratedRiskFormatter.FormatSummary(
                            integratedResult);

                    string integratedDetail =
                        IntegratedRiskFormatter.Format(
                            integratedResult);

                    summary.AppendLine();
                    summary.AppendLine(integratedSummary);

                    output.AppendLine();
                    output.AppendLine(integratedDetail);

                    latestIntegratedRisk = integratedResult;

                    // 두 규칙 기반 위험 판정을 명확하게 구분
                    riskValue.Text =
                        $"기존: {analysisSummary.OverallRisk}" +
                        Environment.NewLine +
                        $"통합: {integratedResult.Risk}";

                    riskValue.ForeColor =
                        UiStatusPresenter.GetRiskColor(
                            integratedResult.Risk);
                }
                catch (Exception ex)
                {
                    latestIntegratedRisk = null;

                    riskValue.Text =
                        $"기존: {analysisSummary.OverallRisk}" +
                        Environment.NewLine +
                        "통합: UNAVAILABLE";

                    output.AppendLine();
                    output.AppendLine(
                        "Integrated Risk Analysis: UNAVAILABLE");

                    output.AppendLine(
                        $"Error Type: {ex.GetType().Name}");

                    reportLimitations +=
                        Environment.NewLine +
                        "- 통합 위험 판정을 완료하지 못했습니다.";
                }

                // 통합 위험 판정까지 포함된 최종 결과 표시
                resultBox.Text = output.ToString();

                reportSummary = summary.ToString();
                reportEvidence = output.ToString();

                reportLimitations =
                    string.IsNullOrWhiteSpace(reportLimitations)
                        ? ""
                        : reportLimitations.Trim();

                // 분석이 완료된 경우에만 보고서 저장 허용
                reportReady = true;
                reportButton.Enabled = true;

                // 통합 위험 판정이 존재할 때만 AI 분석 허용
                aiAnalysisButton.Enabled =
                    latestIntegratedRisk != null;
            }
            finally
            {
                // MSI 데이터베이스 핸들 해제
                MsiDatabaseReader.CloseDatabase(database);
            }
        }
        catch (Exception ex)
        {
            // MSI 분석 실패 상태 표시
            productValue.Text = "MSI 분석 실패";

            // 위험 판정 상태 초기화
            riskValue.Text = "ERROR";
            riskValue.ForeColor = Color.FromArgb(248, 113, 113);

            // 사용자 쓰기 권한 상태 초기화
            writableValue.Text = "UNKNOWN";
            writableValue.ForeColor = Color.FromArgb(148, 163, 184);

            // 실행 검증 상태 초기화
            verificationValue.Text = "NOT VERIFIED";
            verificationValue.ForeColor = Color.FromArgb(148, 163, 184);

            // 분석 도중 오류가 발생한 경우 CustomAction 정보 초기화
            actionNameValue.Text = "-";
            actionTypeValue.Text = "-";
            actionBaseTypeValue.Text = "-";
            actionKindValue.Text = "-";
            executionValue.Text = "-";
            impersonationValue.Text = "-";

            // 사용자에게 실제 오류 원인 안내
            reasonValue.Text = $"MSI 분석 실패: {ex.Message}";

            // 오류 발생 시 보고서 저장 차단
            reportReady = false;
            latestDynamicEvidence = null;
            latestIntegratedRisk = null;

            latestAiAnalysis = null;
            aiAnalysisButton.Enabled = false;
            latestIntegrityReport = "";
            reportButton.Enabled = false;

            // 미완료 분석 및 이전 보고서 데이터 초기화
            reportSummary = "";
            reportEvidence = "";
            reportLimitations = "";

            // 사용자용 오류 정보와 기술적 오류 정보 구분
            var errorOutput = new StringBuilder();

            errorOutput.AppendLine("========== MSI ANALYSIS ERROR ==========");
            errorOutput.AppendLine($"File: {dialog.FileName}");
            errorOutput.AppendLine("Status: ERROR");
            errorOutput.AppendLine($"Reason: {ex.Message}");
            errorOutput.AppendLine();

            errorOutput.AppendLine("[ANALYSIS LIMITATION]");
            errorOutput.AppendLine("MSI 분석을 완료하지 못했습니다.");
            errorOutput.AppendLine("위험 여부를 판단할 수 없습니다.");
            errorOutput.AppendLine("유효한 MSI 파일인지 확인한 후 다시 시도하십시오.");
            errorOutput.AppendLine();

            errorOutput.AppendLine("[TECHNICAL ERROR DETAILS]");
            errorOutput.AppendLine(ex.ToString());

            resultBox.Text = errorOutput.ToString();
        }
    }

    // 공통 MSI 데이터베이스 모듈을 사용하여 속성 조회
    private static string GetProperty(
        IntPtr database, string property)
    {
        return MsiDatabaseReader.ReadProperty(
            database, property) ?? "(not found)";
    }
}
