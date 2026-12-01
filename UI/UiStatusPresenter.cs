using System.Drawing;
using System.Windows.Forms;

namespace MSIRiskAnalyzer;

internal static class UiStatusPresenter
{
    // 통합 위험 판정값을 변경하지 않고 색상만 선택
    public static Color GetRiskColor(
        IntegratedRiskStatus risk)
    {
        return risk switch
        {
            IntegratedRiskStatus.SupportedRisk =>
                UiTheme.Danger,

            IntegratedRiskStatus.PotentialRisk =>
                UiTheme.Potential,

            IntegratedRiskStatus.ReviewRequired =>
                UiTheme.Warning,

            _ => UiTheme.Neutral
        };
    }

    // 기존 위험 상태 문자열의 표시 색상 선택
    public static Color GetLegacyRiskColor(
        string? status)
    {
        return Normalize(status) switch
        {
            "SUPPORTED RISK" => UiTheme.Danger,
            "POTENTIAL" => UiTheme.Potential,
            "POTENTIAL RISK" => UiTheme.Potential,
            "REVIEW REQUIRED" => UiTheme.Warning,

            _ => UiTheme.Neutral
        };
    }

    // 쓰기 가능성은 위험 판정과 별도로 표현
    public static Color GetWritableColor(
        string? status)
    {
        return Normalize(status) switch
        {
            "DETECTED" => UiTheme.Warning,
            "WRITABLE" => UiTheme.Warning,
            "ALLOWED" => UiTheme.Warning,

            "ACCESS RESTRICTED" => UiTheme.Neutral,
            "NOT CONFIRMED" => UiTheme.Neutral,
            "DENIED" => UiTheme.Neutral,

            _ => UiTheme.Neutral
        };
    }

    // 과거 실행 증거를 비인가 권한상승 성공과 구분
    public static Color GetVerificationColor(
        string? status)
    {
        return Normalize(status) switch
        {
            "HISTORICAL VERIFIED" =>
                UiTheme.Information,

            "HISTORICAL EXECUTION VERIFIED" =>
                UiTheme.Information,

            "VERIFIED" =>
                UiTheme.Information,

            "ACCESS RESTRICTED" =>
                UiTheme.Neutral,

            "BLOCKED" =>
                UiTheme.Neutral,

            _ => UiTheme.Neutral
        };
    }

    // 기존 상태 문자열을 그대로 화면에 표시
    public static void Apply(
        Label label,
        string status,
        Color color)
    {
        ArgumentNullException.ThrowIfNull(label);

        label.Text = status;
        label.ForeColor = color;
    }

    // 색상 선택에만 사용하는 문자열 정규화
    private static string Normalize(string? value)
    {
        return (value ?? "")
            .Trim()
            .Replace('_', ' ')
            .ToUpperInvariant();
    }
}
