using System;
using System.Drawing;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace MSIRiskAnalyzer;

// 기존 위험 판정과 분리된 AI 보조 설명 화면
internal sealed class AiAnalysisForm : Form
{
    private readonly AiAnalysisInput source;
    private readonly AiAnalysisService service = new();

    private readonly Button startButton;
    private readonly Button cancelButton;
    private readonly Button closeButton;

    private readonly Label statusLabel;
    private readonly ProgressBar progressBar;
    private readonly TextBox resultBox;

    private CancellationTokenSource? cancellation;
    private bool running;

    public AiAnalysisServiceResult? LatestResult
    {
        get;
        private set;
    }

    public AiAnalysisForm(
        AiAnalysisInput source,
        AiAnalysisServiceResult? previousResult = null)
    {
        this.source = source ??
            throw new ArgumentNullException(nameof(source));

        LatestResult = previousResult;

        Text = "MSI Security Analyzer - AI 보조 분석";

        UiLayoutHelper.ConfigureForm(this);

        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(980, 740);
        MinimumSize = new Size(680, 540);

        var root = UiLayoutHelper.CreateRootLayout();

        var title = UiControlFactory.CreateTitle(
            "AI 보조 분석");

        

        

        var notice = UiControlFactory.CreateLabel(
            "AI는 기존 위험 판정을 변경하지 않습니다. " +
            "생성된 설명의 의미 정확성은 별도 확인이 필요합니다.",
            true);

        notice.AutoSize = false;

        var toolbar = UiLayoutHelper.CreateToolbar();

        startButton = UiControlFactory.CreateButton(
            "AI 분석 시작", true);

        cancelButton = UiControlFactory.CreateButton(
            "분석 취소");

        closeButton = UiControlFactory.CreateButton(
            "닫기");

        cancelButton.Enabled = false;

        toolbar.Controls.Add(startButton);
        toolbar.Controls.Add(cancelButton);
        toolbar.Controls.Add(closeButton);

        statusLabel = UiControlFactory.CreateLabel(
            "실행 상태: 대기");

        progressBar = new ProgressBar
        {
            Style = ProgressBarStyle.Blocks,
            Minimum = 0,
            Maximum = 100,
            Value = 0,
            MarqueeAnimationSpeed = 0
        };

        resultBox = UiControlFactory.CreateEvidenceBox();

        resultBox.WordWrap = true;
        resultBox.ScrollBars = ScrollBars.Vertical;
        resultBox.Font = UiTheme.CreateBodyFont();

        resultBox.Text =
            "AI 분석 시작 버튼을 누르면 현재 통합 위험 판정에 " +
            "대한 보조 설명을 생성합니다." +
            Environment.NewLine +
            Environment.NewLine +
            "원본 위험 판정과 증거는 변경되지 않습니다.";

        UiLayoutHelper.AddRow(
            root, title, SizeType.Absolute, 48);

        UiLayoutHelper.AddRow(
            root, notice, SizeType.Absolute, 52);

        UiLayoutHelper.AddRow(
            root, toolbar, SizeType.AutoSize);

        UiLayoutHelper.AddRow(
            root, statusLabel, SizeType.Absolute, 32);

        UiLayoutHelper.AddRow(
            root, progressBar, SizeType.Absolute, 18);

        UiLayoutHelper.AddRow(
            root, resultBox, SizeType.Percent, 100);

        Controls.Add(root);

        startButton.Click += async (_, _) =>
            await RunAnalysisAsync();

        cancelButton.Click += (_, _) =>
            RequestCancellation();

        closeButton.Click += (_, _) =>
            Close();

        FormClosing += (_, e) =>
        {
            // 실행 중 창을 닫으면 먼저 취소를 요청
            if (running)
            {
                e.Cancel = true;
                RequestCancellation();
            }
        };

        if (LatestResult != null)
            DisplayResult(LatestResult);
    }

    private void RequestCancellation()
    {
        if (!running || cancellation == null)
            return;

        cancelButton.Enabled = false;

        statusLabel.Text = "실행 상태: 취소 요청 중";

        cancellation.Cancel();
    }

    private async Task RunAnalysisAsync()
    {
        if (running)
            return;

        // 이전 결과가 새로운 실행 결과로 오인되지 않도록 제거
        LatestResult = null;

        running = true;
        startButton.Enabled = false;
        cancelButton.Enabled = true;
        closeButton.Enabled = false;

        statusLabel.ForeColor = UiTheme.Information;
        statusLabel.Text = "실행 상태: AI 설명 생성 중";

        progressBar.Value = 0;
        progressBar.Style = ProgressBarStyle.Marquee;
        progressBar.MarqueeAnimationSpeed = 30;

        resultBox.Text =
            "로컬 LLM이 설명을 생성하고 있습니다." +
            Environment.NewLine +
            "기존 위험 판정은 변경되지 않습니다.";

        using var requestCancellation =
            new CancellationTokenSource();

        cancellation = requestCancellation;

        try
        {
            // GUI 스레드와 분리하여 분석 및 응답 검증 수행
            var result = await Task.Run(
                () => service.AnalyzeAsync(
                    source, requestCancellation.Token));

            // 취소 요청 이후 도착한 설명은 채택하지 않음
            if (requestCancellation.IsCancellationRequested)
            {
                // 취소 상태는 보존하고 생성된 설명은 폐기
                LatestResult =
                    result.Status == AiAnalysisServiceStatus.Cancelled
                        ? result
                        : result.AsCancelled();

                statusLabel.Text = "실행 상태: 취소됨";
                statusLabel.ForeColor = UiTheme.TextMuted;

                resultBox.Text =
                    "AI 분석이 취소되었습니다. " +
                    "기존 분석 결과는 유지됩니다.";

                return;
            }

            LatestResult = result;

            DisplayResult(result);
        }
        catch (Exception)
        {
            // 예외 원문은 노출하지 않고 실행 상태만 보존
            LatestResult = new AiAnalysisServiceResult
            {
                Status = requestCancellation.IsCancellationRequested
                    ? AiAnalysisServiceStatus.Cancelled
                    : AiAnalysisServiceStatus.UnexpectedError,

                AnalysisId = source.AnalysisId.ToString(),

                ErrorCode = requestCancellation.IsCancellationRequested
                    ? "Cancelled"
                    : "UnexpectedError"
            };

            if (requestCancellation.IsCancellationRequested)
            {
                DisplayResult(LatestResult);
                return;
            }

            statusLabel.Text = "실행 상태: 오류";
            statusLabel.ForeColor = UiTheme.Danger;

            resultBox.Text =
                "AI 보조 분석 중 오류가 발생했습니다." +
                Environment.NewLine +
                "기존 규칙 기반 분석 결과는 유지됩니다.";
        }
        finally
        {
            cancellation = null;
            running = false;

            progressBar.MarqueeAnimationSpeed = 0;
            progressBar.Style = ProgressBarStyle.Blocks;

            progressBar.Value =
                LatestResult?.Success == true ? 100 : 0;

            startButton.Enabled = true;
            cancelButton.Enabled = false;
            closeButton.Enabled = true;
        }
    }

    private void DisplayResult(AiAnalysisServiceResult result)
    {
        statusLabel.Text =
            $"실행 상태: {GetStatusText(result.Status)}" +
            $" | {result.ElapsedSeconds:F2}초";

        statusLabel.ForeColor = result.Success
            ? UiTheme.Success
            : result.Status == AiAnalysisServiceStatus.Cancelled
                ? UiTheme.TextMuted
                : UiTheme.Warning;

        progressBar.Value = result.Success ? 100 : 0;

        var output = new StringBuilder();

        output.AppendLine("========== AI 보조 분석 ==========");
        output.AppendLine();

        output.AppendLine($"분석 식별자: {result.AnalysisId}");
        output.AppendLine($"모델: {result.Model}");
        output.AppendLine($"실행 상태: {result.Status}");
        output.AppendLine($"소요 시간: {result.ElapsedSeconds:F2}초");
        output.AppendLine("위험 판정 변경: 없음");
        output.AppendLine();

        output.AppendLine("[입력 범위 및 검증 정보]");
        output.AppendLine(
            $"포함된 CustomAction: {result.IncludedActionCount}");

        output.AppendLine(
            $"제외된 CustomAction: {result.OmittedActionCount}");

        output.AppendLine(
            $"포함된 증거: {result.IncludedEvidenceCount}");

        output.AppendLine(
            $"제외된 증거: {result.OmittedEvidenceCount}");

        output.AppendLine(
            $"입력 제한 여부: {result.InputTruncated}");

        output.AppendLine(
            $"선별 제한 도달: {result.SelectionLimitReached}");

        output.AppendLine(
            $"응답 구조 검증: {result.ResponseStructureValidated}");

        output.AppendLine(
            $"증거 식별자 검증: {result.ValidatedEvidenceCount}" +
            $"/{result.ExpectedEvidenceCount}");

        output.AppendLine(
            $"사실 일치 검사: {result.FactConsistencyVerified}");

        output.AppendLine(
            $"의미 정확성 검증: {result.SemanticAccuracyVerified}");

        output.AppendLine(
            $"의미 품질 검사 시도: {result.SemanticQualityCheckAttempted}");

        output.AppendLine(
            $"의미 품질 검사 통과: {result.SemanticQualityPassed}");

        output.AppendLine("의미 품질 검사 경고:");

        if (result.SemanticQualityWarnings.Count == 0)
        {
            output.AppendLine("- 없음");
        }
        else
        {
            foreach (string warning in result.SemanticQualityWarnings)
                output.AppendLine($"- {warning}");
        }

        output.AppendLine();

        // 실패한 응답의 원본 내용은 표시하지 않음
        if (!result.Success || result.Content == null)
        {
            output.AppendLine("[AI 설명 생성 실패]");
            output.AppendLine(
                $"상태: {GetStatusText(result.Status)}");

            output.AppendLine(
                $"오류 코드: {result.ErrorCode}");

            output.AppendLine(
                "검증된 AI 설명을 사용할 수 없습니다.");

            output.AppendLine(
                "기존 규칙 기반 분석 결과는 유지됩니다.");

            resultBox.Text = output.ToString();
            return;
        }

        var content = result.Content;

        output.AppendLine("[1. AI 분석 요약]");
        output.AppendLine(content.Summary);
        output.AppendLine();

        output.AppendLine("[2. 위험 판정 설명]");
        output.AppendLine(content.RiskExplanation);
        output.AppendLine();

        output.AppendLine("[3. 증거별 설명]");

        foreach (var evidence in content.EvidenceExplanations)
        {
            output.AppendLine(
                $"[{evidence.Reference}] {evidence.Explanation}");

            output.AppendLine();
        }

        output.AppendLine("[4. 대응 방안]");

        foreach (var recommendation in content.Recommendations)
            output.AppendLine("- " + recommendation);

        output.AppendLine();
        output.AppendLine("[5. 분석 한계]");

        foreach (var limitation in content.Limitations)
            output.AppendLine("- " + limitation);

        if (result.InputTruncated || result.SelectionLimitReached)
        {
            output.AppendLine(
                "- 일부 분석 항목 또는 증거가 AI 입력에서 " +
                "제외되었으므로 전체 분석을 설명하지 못할 수 있습니다.");
        }

        output.AppendLine();
        output.AppendLine("[AI 설명 사용 시 주의사항]");
        output.AppendLine(
            "- AI 설명은 기존 위험 판정을 대체하지 않습니다.");

        output.AppendLine(
            "- 응답 구조 검증은 의미 정확성을 보장하지 않습니다.");

        output.AppendLine(
            "- 최종 판단은 원본 규칙 기반 분석과 증거를 기준으로 합니다.");

        resultBox.Text = output.ToString();
        resultBox.SelectionStart = 0;
        resultBox.ScrollToCaret();
    }

    private static string GetStatusText(
        AiAnalysisServiceStatus status)
    {
        return status switch
        {
            AiAnalysisServiceStatus.NotStarted => "대기",
            AiAnalysisServiceStatus.Completed => "분석 완료",
            AiAnalysisServiceStatus.InvalidInput => "입력 오류",
            AiAnalysisServiceStatus.PromptBuildFailed =>
                "프롬프트 생성 실패",
            AiAnalysisServiceStatus.ConnectionFailed =>
                "Ollama 연결 실패",
            AiAnalysisServiceStatus.Timeout => "시간 초과",
            AiAnalysisServiceStatus.Cancelled => "취소됨",
            AiAnalysisServiceStatus.GenerationFailed =>
                "설명 생성 실패",
            AiAnalysisServiceStatus.ResponseValidationFailed =>
                "응답 검증 실패",
            _ => "처리 오류"
        };
    }
}

