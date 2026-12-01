namespace MSIRiskAnalyzer;

public static class SysmonEventClassifier
{
    public static SysmonEventCategory ClassifyCategory(
        int eventId)
    {
        return eventId switch
        {
            1 or 5 => SysmonEventCategory.Process,
            11 or 23 or 26 => SysmonEventCategory.File,
            12 or 13 or 14 => SysmonEventCategory.Registry,
            7 => SysmonEventCategory.ImageLoad,
            _ => SysmonEventCategory.Unknown
        };
    }

    public static string GetEventName(int eventId)
    {
        return eventId switch
        {
            1 => "Process Create",
            5 => "Process Terminate",
            7 => "Image Load",
            11 => "File Create",
            12 => "Registry Object Create/Delete",
            13 => "Registry Value Set",
            14 => "Registry Rename",
            23 => "File Delete",
            26 => "File Delete Detected",
            _ => "Unknown Event"
        };
    }

    public static SysmonAccountKind ClassifyAccount(
        string? user)
    {
        if (string.IsNullOrWhiteSpace(user) ||
            user.Trim() == "-")
        {
            return SysmonAccountKind.Unknown;
        }

        string value = user.Trim().ToUpperInvariant();

        return value switch
        {
            "NT AUTHORITY\\SYSTEM" or "S-1-5-18"
                => SysmonAccountKind.System,

            "NT AUTHORITY\\LOCAL SERVICE" or "S-1-5-19"
                => SysmonAccountKind.LocalService,

            "NT AUTHORITY\\NETWORK SERVICE" or "S-1-5-20"
                => SysmonAccountKind.NetworkService,

            _ => SysmonAccountKind.OtherAccount
        };
    }

    // 경로의 마지막 파일명만 추출
    public static string GetProcessName(string? image)
    {
        if (string.IsNullOrWhiteSpace(image))
            return "";

        string value = image.Trim();

        int index = Math.Max(
            value.LastIndexOf('\\'),
            value.LastIndexOf('/'));

        return value[(index + 1)..];
    }

    public static bool IsMsiProcess(string? image)
    {
        return GetProcessName(image).Equals(
            "msiexec.exe",
            StringComparison.OrdinalIgnoreCase);
    }
}
