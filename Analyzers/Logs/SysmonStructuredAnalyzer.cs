namespace MSIRiskAnalyzer;

public static class SysmonStructuredAnalyzer
{
    public static SysmonAnalysisResult Analyze(
        SysmonCollectionResult collection)
    {
        ArgumentNullException.ThrowIfNull(collection);

        var result = new SysmonAnalysisResult
        {
            Collection = collection
        };

        result.Limitations.AddRange(collection.Limitations);

        result.Limitations.Add(
            "프로세스 관계는 수집된 동일 컴퓨터의 GUID 기록을 기준으로 분석합니다.");

        result.Limitations.Add(
            "msiexec 파일명 일치는 실행 파일의 진위나 MSI 실행을 확정하지 않습니다.");

        result.Limitations.Add(
            "SYSTEM 계정 기록만으로 비인가 권한상승을 확정하지 않습니다.");

        result.Limitations.Add(
            "기타 사용자 분류는 일반 사용자 계정임을 의미하지 않습니다.");

        result.Limitations.Add(
            "경로 필터는 문자열 부분 일치이며 실제 파일 동일성을 검증하지 않습니다.");

        // 프로세스 생성 이벤트를 컴퓨터와 GUID 기준으로 색인
        var processIndex = collection.Events
            .Where(e =>
                e.EventId == 1 &&
                !string.IsNullOrWhiteSpace(e.Computer) &&
                TryGetGuid(e.ProcessGuid, out _))
            .GroupBy(GetProcessKey)
            .ToDictionary(
                group => group.Key,
                group => group.ToList());

        foreach (var data in collection.Events)
        {
            var item = new SysmonAnalyzedEvent
            {
                Event = data,
                Category =
                    SysmonEventClassifier.ClassifyCategory(
                        data.EventId),

                EventName =
                    SysmonEventClassifier.GetEventName(
                        data.EventId),

                AccountKind =
                    SysmonEventClassifier.ClassifyAccount(
                        data.User),

                IsMsiProcessCandidate =
                    SysmonEventClassifier.IsMsiProcess(
                        data.Image)
            };

            item.Warnings.AddRange(data.Warnings);

            // 프로세스 생성 이벤트의 직접 부모 관계 확인
            if (data.EventId == 1)
            {
                AnalyzeParent(item, processIndex);
            }

            // 파일 및 레지스트리 이벤트도 생성 프로세스와 연계
            item.IsMsiDescendantCandidate =
                !item.IsMsiProcessCandidate &&
                HasMsiAncestor(data, processIndex);

            result.Events.Add(item);
        }

        return result;
    }

    private static void AnalyzeParent(
        SysmonAnalyzedEvent item,
        Dictionary<(string, Guid),
            List<SysmonEventInfo>> index)
    {
        var child = item.Event;

        if (string.IsNullOrWhiteSpace(child.Computer) ||
            !TryGetGuid(child.ParentProcessGuid,
                out Guid parentGuid) ||
            !TryGetGuid(child.ProcessGuid,
                out Guid childGuid))
        {
            item.ParentLinkStatus =
                SysmonProcessLinkStatus.MissingGuid;

            return;
        }

        if (parentGuid == childGuid)
        {
            item.ParentLinkStatus =
                SysmonProcessLinkStatus.InvalidRelationship;

            return;
        }

        var key = (
            child.Computer.Trim().ToUpperInvariant(),
            parentGuid);

        if (!index.TryGetValue(key, out var parents))
        {
            item.ParentLinkStatus =
                SysmonProcessLinkStatus.ParentNotCollected;

            return;
        }

        if (parents.Count != 1)
        {
            item.ParentLinkStatus =
                SysmonProcessLinkStatus.AmbiguousParent;

            return;
        }

        var parent = parents[0];

        if (!IsChronological(parent, child))
        {
            item.ParentLinkStatus =
                SysmonProcessLinkStatus.InvalidRelationship;

            return;
        }

        item.ParentLinkStatus =
            SysmonProcessLinkStatus.Linked;

        item.LinkedParentRecordId = parent.RecordId;
        item.LinkedParentImage = parent.Image;
    }

    private static bool HasMsiAncestor(
        SysmonEventInfo data,
        Dictionary<(string, Guid),
            List<SysmonEventInfo>> index)
    {
        if (string.IsNullOrWhiteSpace(data.Computer) ||
            !TryGetGuid(data.ProcessGuid, out Guid processGuid))
        {
            return false;
        }

        string computer =
            data.Computer.Trim().ToUpperInvariant();

        var visited = new HashSet<Guid> { processGuid };

        SysmonEventInfo current = data;

        // 프로세스 생성 외 이벤트는 생성 기록부터 확인
        if (data.EventId != 1)
        {
            if (!index.TryGetValue(
                    (computer, processGuid), out var origins) ||
                origins.Count != 1 ||
                !IsChronological(origins[0], data))
            {
                return false;
            }

            current = origins[0];

            if (SysmonEventClassifier.IsMsiProcess(
                    current.Image))
                return true;
        }

        // 순환 관계 및 과도한 탐색 방지
        for (int depth = 0; depth < 64; depth++)
        {
            if (!TryGetGuid(current.ParentProcessGuid,
                    out Guid parentGuid) ||
                !visited.Add(parentGuid))
            {
                return false;
            }

            if (!index.TryGetValue(
                    (computer, parentGuid), out var parents) ||
                parents.Count != 1)
            {
                return false;
            }

            var parent = parents[0];

            if (!IsChronological(parent, current))
                return false;

            if (SysmonEventClassifier.IsMsiProcess(parent.Image))
                return true;

            current = parent;
        }

        return false;
    }

    private static bool IsChronological(
        SysmonEventInfo earlier,
        SysmonEventInfo later)
    {
        return earlier.TimestampUtc.HasValue &&
            later.TimestampUtc.HasValue &&
            earlier.TimestampUtc.Value <=
                later.TimestampUtc.Value;
    }

    private static (string, Guid) GetProcessKey(
        SysmonEventInfo data)
    {
        return (
            data.Computer.Trim().ToUpperInvariant(),
            Guid.Parse(data.ProcessGuid));
    }

    private static bool TryGetGuid(
        string? value,
        out Guid guid)
    {
        return Guid.TryParse(value, out guid) &&
            guid != Guid.Empty;
    }
}
