namespace MSIRiskAnalyzer;

public static class SysmonEventFilter
{
    public static List<SysmonAnalyzedEvent> Apply(
        IEnumerable<SysmonAnalyzedEvent> events,
        SysmonEventFilterOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(events);

        options ??= new SysmonEventFilterOptions();

        var eventIds = options.EventIds.ToHashSet();

        var processNames = options.ProcessNames
            .Where(name => !string.IsNullOrWhiteSpace(name))
            .Select(SysmonEventClassifier.GetProcessName)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var results = new List<SysmonAnalyzedEvent>();

        foreach (var item in events)
        {
            var data = item.Event;

            // 동일 종류의 필터는 OR, 서로 다른 조건은 AND
            if (eventIds.Count > 0 &&
                !eventIds.Contains(data.EventId))
                continue;

            if (processNames.Count > 0 &&
                !processNames.Contains(
                    SysmonEventClassifier.GetProcessName(
                        data.Image)))
                continue;

            if (options.SystemOnly &&
                item.AccountKind != SysmonAccountKind.System)
                continue;

            if (options.MsiRelatedOnly &&
                !item.IsMsiProcessCandidate &&
                !item.IsMsiDescendantCandidate)
                continue;

            if (!string.IsNullOrWhiteSpace(options.UserContains) &&
                !Contains(data.User, options.UserContains))
                continue;

            // 명령줄 검색과 실제 경로 필드 검색을 구분
            if (!string.IsNullOrWhiteSpace(options.PathContains))
            {
                string path = options.PathContains.Trim();

                bool matched =
                    Contains(data.Image, path) ||
                    Contains(data.ParentImage, path) ||
                    Contains(data.TargetFilename, path) ||
                    Contains(data.TargetObject, path) ||
                    Contains(data.ImageLoaded, path);

                if (!matched)
                    continue;
            }

            results.Add(item);
        }

        return results;
    }

    private static bool Contains(string? value, string search)
    {
        return (value ?? "").Contains(
            search.Trim(),
            StringComparison.OrdinalIgnoreCase);
    }
}
