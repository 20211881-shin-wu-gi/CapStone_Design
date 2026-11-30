using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace MSIRiskAnalyzer;

// 전체 CustomAction 분석 결과 집계
public sealed class AnalysisSummary
{
    public int TotalActions { get; private set; }

    public int AnalyzedActions { get; private set; }

    public int NotApplicableActions { get; private set; }

    public int UnsupportedActions { get; private set; }

    public int UnresolvedActions { get; private set; }

    public int InvalidActions { get; private set; }

    public int FailedActions { get; private set; }

    public int NotAnalyzedActions { get; private set; }

    public int PotentialActions { get; private set; }

    public int ReviewRequiredActions { get; private set; }

    public int UnknownRiskActions { get; private set; }

    public int WritableActions { get; private set; }

    public int UnknownAclActions { get; private set; }

    public int IncompleteActions =>
        UnsupportedActions +
        UnresolvedActions +
        InvalidActions +
        FailedActions +
        NotAnalyzedActions;

    public string OverallRisk { get; private set; } = "UNKNOWN";

    public string OverallAcl { get; private set; } = "UNKNOWN";

    // 개별 분석 결과를 기반으로 전체 통계 생성
    public static AnalysisSummary Create(
        IEnumerable<AnalysisResult> results)
    {
        ArgumentNullException.ThrowIfNull(results);

        var actions = results.ToList();

        var summary = new AnalysisSummary
        {
            TotalActions = actions.Count
        };

        foreach (AnalysisResult result in actions)
        {
            // 분석 수행 상태 집계
            switch (result.AnalysisStatus)
            {
                case ActionAnalysisStatus.Analyzed:
                    summary.AnalyzedActions++;
                    break;

                case ActionAnalysisStatus.NotApplicable:
                    summary.NotApplicableActions++;
                    break;

                case ActionAnalysisStatus.Unsupported:
                    summary.UnsupportedActions++;
                    break;

                case ActionAnalysisStatus.Unresolved:
                    summary.UnresolvedActions++;
                    break;

                case ActionAnalysisStatus.Invalid:
                    summary.InvalidActions++;
                    break;

                case ActionAnalysisStatus.Failed:
                    summary.FailedActions++;
                    break;

                default:
                    summary.NotAnalyzedActions++;
                    break;
            }

            // 현재 규칙의 적용 대상이 아닌 경우
            // 위험 및 ACL 판정 집계에서 제외
            if (result.AnalysisStatus ==
                ActionAnalysisStatus.NotApplicable)
            {
                continue;
            }

            // 개별 위험 등급 집계
            switch (result.Risk)
            {
                case RiskStatus.Potential:
                    summary.PotentialActions++;
                    break;

                case RiskStatus.ReviewRequired:
                    summary.ReviewRequiredActions++;
                    break;

                default:
                    summary.UnknownRiskActions++;
                    break;
            }

            // 개별 ACL 판정 집계
            if (result.Acl == AclStatus.Detected)
            {
                summary.WritableActions++;
            }
            else if (result.Acl == AclStatus.Unknown ||
                     result.AnalysisStatus !=
                     ActionAnalysisStatus.Analyzed)
            {
                summary.UnknownAclActions++;
            }
        }

        // 전체 위험 등급 결정
        summary.OverallRisk =
            summary.PotentialActions > 0
                ? "POTENTIAL"
                : summary.IncompleteActions > 0 ||
                  summary.ReviewRequiredActions > 0 ||
                  summary.UnknownRiskActions > 0
                    ? "REVIEW REQUIRED"
                    : "NOT DETECTED";

        // 전체 ACL 판정 결정
        summary.OverallAcl =
            summary.WritableActions > 0
                ? "DETECTED"
                : summary.UnknownAclActions > 0 ||
                  summary.IncompleteActions > 0
                    ? "UNKNOWN"
                    : summary.AnalyzedActions == 0
                        ? "NOT TESTED"
                        : "NOT CONFIRMED";

        return summary;
    }

    // 화면과 보고서에서 공통으로 사용할 통계 생성
    public string ToDisplayText()
    {
        var output = new StringBuilder();

        output.AppendLine(
            "========== CUSTOMACTION ANALYSIS SUMMARY ==========");

        output.AppendLine($"Total Actions          : {TotalActions}");
        output.AppendLine($"Analyzed               : {AnalyzedActions}");
        output.AppendLine($"Not Applicable         : {NotApplicableActions}");
        output.AppendLine($"Unsupported            : {UnsupportedActions}");
        output.AppendLine($"Unresolved             : {UnresolvedActions}");
        output.AppendLine($"Invalid                : {InvalidActions}");
        output.AppendLine($"Failed                 : {FailedActions}");
        output.AppendLine($"Not Analyzed           : {NotAnalyzedActions}");
        output.AppendLine($"Incomplete Actions     : {IncompleteActions}");

        output.AppendLine();
        output.AppendLine("[RISK STATISTICS]");

        output.AppendLine($"Potential Actions      : {PotentialActions}");
        output.AppendLine($"Review Required Actions: {ReviewRequiredActions}");
        output.AppendLine($"Unknown Risk Actions   : {UnknownRiskActions}");
        output.AppendLine($"Writable ACL Actions   : {WritableActions}");
        output.AppendLine($"Unknown ACL Actions    : {UnknownAclActions}");

        output.AppendLine();
        output.AppendLine("[OVERALL ASSESSMENT]");

        output.AppendLine($"Overall Risk           : {OverallRisk}");
        output.AppendLine($"Overall ACL            : {OverallAcl}");

        output.AppendLine();
        output.AppendLine(
            "Note: NOT DETECTED applies only to the current analysis rules.");

        output.AppendLine(
            "Note: Incomplete analysis does not confirm security.");

        return output.ToString();
    }
}
