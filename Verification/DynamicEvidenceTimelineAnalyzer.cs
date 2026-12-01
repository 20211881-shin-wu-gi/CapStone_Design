namespace MSIRiskAnalyzer;

// 수집된 증거를 시간순으로 정리하는 분석기
public static class DynamicEvidenceTimelineAnalyzer
{
    public static DynamicEvidenceTimelineResult Analyze(
        IEnumerable<DynamicEvidenceInfo>? evidence)
    {
        var result = new DynamicEvidenceTimelineResult();

        result.Limitations.Add(
            "시각이 확인된 과거 증거만 실행 타임라인에 배치합니다.");

        result.Limitations.Add(
            "현재 ACL 및 접근 검사 결과는 과거 실행 시각으로 간주하지 않습니다.");

        result.Limitations.Add(
            "시간순 정렬은 인과관계 또는 동일 실행 세션을 증명하지 않습니다.");

        result.Limitations.Add(
            "서로 다른 컴퓨터의 시계 오차는 보정하지 않습니다.");

        if (evidence is null)
        {
            result.Limitations.Add(
                "입력 증거 목록이 없습니다.");

            return result;
        }

        // 동일 증거 식별자가 반복되는 경우 집계에서 구분
        var seenIds = new HashSet<string>(
            StringComparer.Ordinal);

        foreach (DynamicEvidenceInfo item in evidence)
        {
            result.InputCount++;

            if (item is null ||
                string.IsNullOrWhiteSpace(item.EvidenceId) ||
                item.Source == DynamicEvidenceSource.Unknown ||
                !Enum.IsDefined(item.Source) ||
                !Enum.IsDefined(item.Status))
            {
                result.InvalidEntryCount++;
                continue;
            }

            if (!seenIds.Add(item.EvidenceId))
            {
                result.DuplicateEvidenceCount++;
                continue;
            }

            bool hasUsableTime =
                item.IsHistoricalEvidence &&
                item.TimestampUtc.HasValue &&
                (item.Status == DynamicEvidenceStatus.Available ||
                 item.Status == DynamicEvidenceStatus.Partial);

            var entry = new DynamicEvidenceTimelineEntry
            {
                EvidenceId = item.EvidenceId,

                Source = item.Source,

                Status = item.Status,

                TimestampUtc = hasUsableTime
                    ? item.TimestampUtc?.ToUniversalTime()
                    : null,

                Description = item.Description,

                SourceReference = item.SourceReference,

                TargetPath = item.TargetPath,

                ExecutionUser = item.ExecutionUser,

                ComputerName = item.ComputerName,

                IsHistoricalEvidence = item.IsHistoricalEvidence,

                RuntimeExecutionObserved =
                    item.RuntimeExecutionObserved
            };

            if (hasUsableTime)
            {
                result.TimedEntries.Add(entry);
            }
            else
            {
                result.UntimedEntries.Add(entry);
            }
        }

        // UTC 기준 오름차순 정렬
        result.TimedEntries.Sort((first, second) =>
        {
            int compared = Nullable.Compare(
                first.TimestampUtc,
                second.TimestampUtc);

            if (compared != 0)
                return compared;

            // 동일 시각에서는 식별자 기준으로 출력 순서만 결정
            return string.CompareOrdinal(
                first.EvidenceId,
                second.EvidenceId);
        });

        if (result.DuplicateEvidenceCount > 0)
        {
            result.Limitations.Add(
                "중복 증거 식별자가 발견되어 최초 항목만 유지했습니다.");
        }

        if (result.InvalidEntryCount > 0)
        {
            result.Limitations.Add(
                "유효하지 않은 입력 증거를 타임라인에서 제외했습니다.");
        }

        if (result.TimedCount == 0)
        {
            result.Limitations.Add(
                "시간순으로 배치할 수 있는 실행 증거가 없습니다.");
        }

        return result;
    }
}
