namespace MSIRiskAnalyzer;

// 원본 분석 상태의 의미를 유지하는 변환기
public static class DynamicEvidenceStatusMapper
{
    public static DynamicEvidenceStatus FromStaticAnalysis(
        ActionAnalysisStatus status)
    {
        return status switch
        {
            ActionAnalysisStatus.Analyzed =>
                DynamicEvidenceStatus.Available,

            ActionAnalysisStatus.Unsupported or
            ActionAnalysisStatus.Unresolved =>
                DynamicEvidenceStatus.Partial,

            ActionAnalysisStatus.NotAnalyzed or
            ActionAnalysisStatus.NotApplicable =>
                DynamicEvidenceStatus.NotCollected,

            ActionAnalysisStatus.Invalid =>
                DynamicEvidenceStatus.Invalid,

            ActionAnalysisStatus.Failed =>
                DynamicEvidenceStatus.Failed,

            _ => DynamicEvidenceStatus.Invalid
        };
    }

    public static DynamicEvidenceStatus FromAclInspection(
        CustomActionAclInspectionStatus status)
    {
        return status switch
        {
            CustomActionAclInspectionStatus.Completed =>
                DynamicEvidenceStatus.Available,

            CustomActionAclInspectionStatus.Partial or
            CustomActionAclInspectionStatus.RuntimeRequired or
            CustomActionAclInspectionStatus.Unsupported =>
                DynamicEvidenceStatus.Partial,

            CustomActionAclInspectionStatus.NotAnalyzed =>
                DynamicEvidenceStatus.NotCollected,

            CustomActionAclInspectionStatus.NotFound =>
                DynamicEvidenceStatus.NotFound,

            CustomActionAclInspectionStatus.AccessRestricted or
            CustomActionAclInspectionStatus.SensitiveRestricted =>
                DynamicEvidenceStatus.AccessRestricted,

            CustomActionAclInspectionStatus.Invalid =>
                DynamicEvidenceStatus.Invalid,

            CustomActionAclInspectionStatus.Failed =>
                DynamicEvidenceStatus.Failed,

            _ => DynamicEvidenceStatus.Invalid
        };
    }

    public static DynamicEvidenceStatus FromSysmonCollection(
        SysmonCollectionStatus status)
    {
        return status switch
        {
            SysmonCollectionStatus.Completed =>
                DynamicEvidenceStatus.Available,

            SysmonCollectionStatus.Partial =>
                DynamicEvidenceStatus.Partial,

            SysmonCollectionStatus.NoEvents or
            SysmonCollectionStatus.LogUnavailable =>
                DynamicEvidenceStatus.NotFound,

            SysmonCollectionStatus.AccessRestricted =>
                DynamicEvidenceStatus.AccessRestricted,

            SysmonCollectionStatus.InvalidOptions =>
                DynamicEvidenceStatus.Invalid,

            SysmonCollectionStatus.Failed =>
                DynamicEvidenceStatus.Failed,

            SysmonCollectionStatus.NotCollected =>
                DynamicEvidenceStatus.NotCollected,

            _ => DynamicEvidenceStatus.Invalid
        };
    }

    public static DynamicEvidenceStatus FromCanary(
        CanaryVerificationResult result)
    {
        string status = (result.Status ?? "")
            .Trim()
            .ToUpperInvariant();

        if (status == "ACCESS RESTRICTED")
            return DynamicEvidenceStatus.AccessRestricted;

        if (status == "VERIFICATION ERROR")
            return DynamicEvidenceStatus.Failed;

        if (result.Verified)
            return DynamicEvidenceStatus.Available;

        // 미검증 상태는 실행되지 않았다는 의미가 아님
        return DynamicEvidenceStatus.Partial;
    }

    public static DynamicEvidenceStatus FromMsiLog(
        MsiLogResult result)
    {
        if (string.IsNullOrWhiteSpace(result.FilePath))
            return DynamicEvidenceStatus.Invalid;

        if (string.IsNullOrWhiteSpace(result.Result) ||
            string.Equals(
                result.Result,
                "UNKNOWN",
                StringComparison.OrdinalIgnoreCase))
        {
            return DynamicEvidenceStatus.Partial;
        }

        // 설치 실패 로그도 유효한 분석 증거가 될 수 있음
        return DynamicEvidenceStatus.Available;
    }
}
