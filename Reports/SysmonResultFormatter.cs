using System.Text;

namespace MSIRiskAnalyzer;

public static class SysmonResultFormatter
{
    public static string FormatSummary(
        SysmonAnalysisResult analysis,
        IReadOnlyCollection<SysmonAnalyzedEvent> filtered)
    {
        var output = new StringBuilder();
        var collection = analysis.Collection;

        output.AppendLine("========== SYSMON ANALYSIS ==========");

        if (collection != null)
        {
            output.AppendLine($"Collection Status: {collection.Status}");
            output.AppendLine($"Reason: {Safe(collection.Reason)}");
            output.AppendLine($"Start UTC: {collection.StartTimeUtc:O}");
            output.AppendLine($"End UTC: {collection.EndTimeUtc:O}");
            output.AppendLine(
                $"Event IDs: {string.Join(", ", collection.RequestedEventIds)}");

            output.AppendLine($"Maximum Records: {collection.MaxEvents}");
            output.AppendLine($"Read Records: {collection.ReadRecordCount}");
            output.AppendLine($"Parse Failures: {collection.ParseFailureCount}");
            output.AppendLine($"Limit Reached: {collection.LimitReached}");
            output.AppendLine($"Query Exhausted: {collection.QueryExhausted}");
            output.AppendLine($"Log Modified: {collection.LogModified}");
        }

        output.AppendLine();
        output.AppendLine("[COLLECTION SUMMARY]");
        output.AppendLine($"Total Events: {analysis.TotalEventCount}");
        output.AppendLine($"Process Events: {analysis.ProcessEventCount}");
        output.AppendLine($"File Events: {analysis.FileEventCount}");
        output.AppendLine($"Registry Events: {analysis.RegistryEventCount}");
        output.AppendLine($"Image Load Events: {analysis.ImageLoadEventCount}");
        output.AppendLine($"SYSTEM Events: {analysis.SystemEventCount}");
        output.AppendLine($"MSI Candidates: {analysis.MsiProcessCandidateCount}");
        output.AppendLine($"MSI Descendant Candidates: {analysis.MsiDescendantCandidateCount}");
        output.AppendLine($"Linked Parents: {analysis.LinkedParentCount}");

        output.AppendLine();
        output.AppendLine("[FILTERED SUMMARY]");
        output.AppendLine($"Matched Events: {filtered.Count}");

        output.AppendLine(
            $"Matched SYSTEM Events: {filtered.Count(e =>
                e.AccountKind == SysmonAccountKind.System)}");

        output.AppendLine(
            $"Matched MSI Candidates: {filtered.Count(e =>
                e.IsMsiProcessCandidate ||
                e.IsMsiDescendantCandidate)}");

        output.AppendLine(
            "Unauthorized Privilege Escalation Verified: False");

        return output.ToString();
    }

    public static string FormatEvent(SysmonAnalyzedEvent item)
    {
        var data = item.Event;
        var output = new StringBuilder();

        output.AppendLine($"Event ID: {data.EventId}");
        output.AppendLine($"Event Name: {Safe(item.EventName)}");
        output.AppendLine($"Category: {item.Category}");
        output.AppendLine($"Record ID: {data.RecordId}");
        output.AppendLine($"Timestamp UTC: {data.TimestampUtc:O}");
        output.AppendLine($"EventData UTC: {data.EventDataUtcTime:O}");
        output.AppendLine($"Computer: {Safe(data.Computer)}");
        output.AppendLine($"Image: {Safe(data.Image)}");
        output.AppendLine($"Process ID: {data.ProcessId}");
        output.AppendLine($"Process GUID: {Safe(data.ProcessGuid)}");
        output.AppendLine($"User: {Safe(data.User)}");
        output.AppendLine($"Account Kind: {item.AccountKind}");
        output.AppendLine($"Integrity Level: {Safe(data.IntegrityLevel)}");
        output.AppendLine($"Parent Image: {Safe(data.ParentImage)}");
        output.AppendLine($"Parent User: {Safe(data.ParentUser)}");
        output.AppendLine($"Parent PID: {data.ParentProcessId}");
        output.AppendLine($"Parent GUID: {Safe(data.ParentProcessGuid)}");
        output.AppendLine($"Parent Link: {item.ParentLinkStatus}");
        output.AppendLine($"Linked Parent Record: {item.LinkedParentRecordId}");
        output.AppendLine($"Linked Parent Image: {Safe(item.LinkedParentImage)}");
        output.AppendLine($"Target Filename: {Safe(data.TargetFilename)}");
        output.AppendLine($"Target Object: {Safe(data.TargetObject)}");
        output.AppendLine($"Image Loaded: {Safe(data.ImageLoaded)}");
        output.AppendLine($"Hashes: {Safe(data.Hashes)}");

        output.AppendLine(
            $"MSI Process Candidate: {item.IsMsiProcessCandidate}");

        output.AppendLine(
            $"MSI Descendant Candidate: {item.IsMsiDescendantCandidate}");

        // 명령줄과 레지스트리 값 등의 민감 정보는 기본 출력에서 제외
        output.AppendLine("Command Line: OMITTED");
        output.AppendLine("Parent Command Line: OMITTED");
        output.AppendLine("Raw EventData: OMITTED");

        foreach (string warning in item.Warnings)
        {
            output.AppendLine($"Warning: {Safe(warning)}");
        }

        output.AppendLine(
            "Unauthorized Privilege Escalation Verified: False");

        return output.ToString();
    }

    public static string FormatLimitations(
        SysmonAnalysisResult analysis)
    {
        var output = new StringBuilder();

        foreach (string limitation in analysis.Limitations.Distinct())
        {
            output.AppendLine("- " + Safe(limitation));
        }

        if (analysis.Collection != null)
        {
            foreach (string error in analysis.Collection.Errors)
            {
                output.AppendLine("- Collection Error: " + Safe(error));
            }
        }

        output.AppendLine(
            "- 명령줄 및 원본 EventData는 기본 보고서에서 제외됩니다.");

        output.AppendLine(
            "- 파일 경로와 사용자명에는 민감 정보가 포함될 수 있습니다.");

        output.AppendLine(
            "- 보고서에는 필터에 일치한 이벤트만 포함됩니다.");

        output.AppendLine(
            "- Sysmon 로그는 모든 파일 읽기 및 쓰기 접근을 기록하지 않습니다.");

        return output.ToString();
    }

    public static string FormatEvidence(
        IEnumerable<SysmonAnalyzedEvent> events)
    {
        var output = new StringBuilder();
        int index = 0;

        foreach (var item in events)
        {
            output.AppendLine(
                $"========== EVENT {++index} ==========");

            output.AppendLine(FormatEvent(item));
        }

        if (index == 0)
            output.AppendLine("No matching events.");

        return output.ToString();
    }

    // 제어 문자가 보고서 구조를 변경하지 않도록 처리
    public static string Safe(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return "";

        var output = new StringBuilder();

        foreach (char ch in value)
        {
            if (char.IsControl(ch))
                output.Append($"\\u{(int)ch:X4}");
            else
                output.Append(ch);
        }

        return output.ToString();
    }
}
