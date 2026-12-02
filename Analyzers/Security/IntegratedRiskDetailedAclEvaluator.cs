namespace MSIRiskAnalyzer;

// 기존 상세 ACL 결과를 재사용하는 비파괴 증거 평가기
public static class IntegratedRiskDetailedAclEvaluator
{
    public const int MaxTargets = 128;

    public static void Evaluate(
        AnalysisResult action,
        IntegratedRiskActionResult result)
    {
        ArgumentNullException.ThrowIfNull(action);
        ArgumentNullException.ThrowIfNull(result);

        var detailed = action.DetailedAclResult;

        if (detailed == null)
        {
            result.Limitations.Add(
                "상세 ACL 분석 결과가 제공되지 않았습니다.");

            return;
        }

        // 기존 분석 결과와 연결되지 않은 ACL 결과는 사용하지 않음
        if (!action.DetailedAclEvidenceLinked ||
            !action.DetailedAclAnalysisAttempted)
        {
            result.Limitations.Add(
                "상세 ACL 결과와 현재 CustomAction의 연결이 확인되지 않았습니다.");

            return;
        }

        if (detailed.ModificationReported ||
            detailed.RiskVerdictChangeReported)
        {
            Add(
                result,
                IntegratedRiskEvidenceKind.EvidenceConflict,
                IntegratedRiskEvidenceSource.AclAnalysis,
                IntegratedRiskEvidenceStatus.Invalid,
                "",
                "",
                false,
                "상세 ACL 결과에서 변경 관련 상태가 보고되었습니다.");

            return;
        }

        if (detailed.Targets.Count > MaxTargets)
        {
            result.Limitations.Add(
                "상세 ACL 대상 수가 통합 평가 한도를 초과했습니다.");

            return;
        }

        AppendSupplementalAclSummary(action, result);
        AppendSupplementalResourceEvidence(action, result);


        string expectedPath = action.LegacyValidatedFilePath;

        if (!action.PathAnalysisSupported ||
            !IntegratedRiskIdentityMatcher.TryNormalizePath(
                expectedPath,
                out _))
        {
            result.Limitations.Add(
                "기존 분석의 검증된 대상 경로가 없습니다.");

            return;
        }

        // 기존 검사 대상과 동일한 경로만 선택
        var matched = detailed.Targets
            .Where(x =>
                x != null &&
                IntegratedRiskIdentityMatcher.ComparePath(
                    expectedPath,
                    x.InspectedPath) ==
                        IntegratedRiskEvidenceStatus.Satisfied)
            .ToList();

        if (matched.Count != 1)
        {
            Add(
                result,
                IntegratedRiskEvidenceKind.TargetIdentityLinked,
                IntegratedRiskEvidenceSource.AclAnalysis,
                IntegratedRiskEvidenceStatus.InsufficientEvidence,
                expectedPath,
                "",
                false,
                "동일 경로의 단일 상세 ACL 검사 결과를 확인할 수 없습니다.");

            return;
        }

        var target = matched[0];

        if (target.Status ==
            CustomActionAclInspectionStatus.AccessRestricted)
        {
            Add(
                result,
                IntegratedRiskEvidenceKind.EffectiveWriteAccess,
                IntegratedRiskEvidenceSource.EffectiveAccess,
                IntegratedRiskEvidenceStatus.AccessRestricted,
                expectedPath,
                "",
                false,
                "상세 ACL 검사 대상에 대한 접근이 제한되었습니다.");

            return;
        }

        if (!target.PathValidated ||
            !target.ObjectExistenceVerified ||
            !target.ObjectKindVerified ||
            target.ActualObjectKind != AclObjectKind.File ||
            (target.Status != CustomActionAclInspectionStatus.Completed &&
             target.Status != CustomActionAclInspectionStatus.Partial))
        {
            result.Limitations.Add(
                "상세 ACL 대상의 경로 또는 객체 유형 확인이 충분하지 않습니다.");

            return;
        }

        // 경로 문자열 연결과 실제 파일 객체 동일성은 구분
        Add(
            result,
            IntegratedRiskEvidenceKind.TargetIdentityLinked,
            IntegratedRiskEvidenceSource.AclAnalysis,
            IntegratedRiskEvidenceStatus.Satisfied,
            expectedPath,
            "",
            true,
            "기존 검사 경로와 상세 ACL 검사 경로가 일치합니다.");

        // 정적 ACL 및 상위 경로 결과의 수집 여부 기록
        if (target.StaticAclAnalysisPerformed &&
            target.PermissionResult != null)
        {
            result.Limitations.Add(
                "동일 대상의 상세 정적 ACL 결과가 수집되었습니다. 정적 권한은 실제 접근 권한과 구분합니다.");
        }

        if (target.PathResult != null ||
            target.ModificationResult != null)
        {
            Add(
                result,
                IntegratedRiskEvidenceKind.ParentDirectoryWritableIndicator,
                IntegratedRiskEvidenceSource.AclAnalysis,
                IntegratedRiskEvidenceStatus.InsufficientEvidence,
                expectedPath,
                "",
                true,
                "상위 경로 분석 결과가 존재하지만 파일 교체 가능성을 확정하지 않습니다.");
        }

        EvaluateAccess(result, target, expectedPath);
    }


    // 추정 경로의 ACL 결과를 실제 실행 증거와 분리
    private static void AppendSupplementalAclSummary(
        AnalysisResult action,
        IntegratedRiskActionResult result)
    {
        var detailed = action.DetailedAclResult;

        if (detailed == null ||
            !action.DetailedAclEvidenceLinked ||
            !action.DetailedAclAnalysisAttempted ||
            detailed.ModificationReported ||
            detailed.RiskVerdictChangeReported ||
            detailed.ContainsSensitiveReference ||
            detailed.Targets.Count > MaxTargets)
        {
            return;
        }

        var targets = detailed.Targets
            .Where(x => x != null)
            .ToList();

        if (targets.Count == 0)
        {
            return;
        }

        // 기존 검증 경로와 신규 분석 대상을 구분
        var supplemental = targets.Where(x =>
            !action.PathAnalysisSupported ||
            IntegratedRiskIdentityMatcher.ComparePath(
                action.LegacyValidatedFilePath,
                x.InspectedPath) !=
                    IntegratedRiskEvidenceStatus.Satisfied)
            .ToList();

        if (supplemental.Count == 0)
        {
            return;
        }

        int completed = supplemental.Count(x =>
            x.Status ==
                CustomActionAclInspectionStatus.Completed);

        int partial = supplemental.Count(x =>
            x.Status ==
                CustomActionAclInspectionStatus.Partial);

        int notFound = supplemental.Count(x =>
            x.Status ==
                CustomActionAclInspectionStatus.NotFound);

        int restricted = supplemental.Count(x =>
            x.Status ==
                CustomActionAclInspectionStatus.AccessRestricted);

        int staticAcl = supplemental.Count(x =>
            x.StaticAclAnalysisPerformed &&
            x.PermissionResult != null);

        int effectiveAccess = supplemental.Count(x =>
            x.EffectiveAccessAnalysisPerformed &&
            x.EffectiveAccessResult != null);

        // 기존 위험 판정 조건에는 영향을 주지 않는 보조 정보
        result.Limitations.Add(
            $"[SUPPLEMENTAL ACL] Targets={supplemental.Count}, " +
            $"Completed={completed}, Partial={partial}, " +
            $"NotFound={notFound}, Restricted={restricted}, " +
            $"StaticAcl={staticAcl}, " +
            $"EffectiveAccess={effectiveAccess}");

        result.Limitations.Add(
            "신규 실행 리소스의 ACL 분석 결과입니다. " +
            "실제 실행 대상과의 동일성 및 권한상승은 " +
            "별도의 실행 증거가 필요합니다.");
    }


    // 신규 실행 리소스의 ACL 관측을 보조 증거로 연결
    private static void AppendSupplementalResourceEvidence(
        AnalysisResult action,
        IntegratedRiskActionResult result)
    {
        var detailed = action.DetailedAclResult;

        if (detailed == null ||
            !action.DetailedAclEvidenceLinked ||
            !action.DetailedAclAnalysisAttempted ||
            detailed.ContainsSensitiveReference ||
            detailed.ModificationReported ||
            detailed.RiskVerdictChangeReported ||
            detailed.Targets.Count > MaxTargets)
        {
            return;
        }

        // 동일 경로와 동일 관측 상태의 중복 등록 방지
        var seen = new System.Collections.Generic.HashSet<string>(
            StringComparer.OrdinalIgnoreCase);

        foreach (var target in detailed.Targets)
        {
            if (target == null)
            {
                continue;
            }

            // 기존 검증 대상은 기존 증거 평가기에 맡김
            if (action.PathAnalysisSupported &&
                IntegratedRiskIdentityMatcher.ComparePath(
                    action.LegacyValidatedFilePath,
                    target.InspectedPath) ==
                    IntegratedRiskEvidenceStatus.Satisfied)
            {
                continue;
            }

            // 실제 검사 경로가 없는 대상은 개별 증거에서 제외
            if (string.IsNullOrWhiteSpace(target.InspectedPath))
            {
                continue;
            }

            if (!IntegratedRiskIdentityMatcher.TryNormalizePath(
                    target.InspectedPath,
                    out var normalizedPath))
            {
                continue;
            }

            string key = normalizedPath + "|" + target.Status;

            if (!seen.Add(key))
            {
                continue;
            }

            bool staticAcl =
                target.StaticAclAnalysisPerformed &&
                target.PermissionResult != null;

            bool effectiveAccess =
                target.EffectiveAccessAnalysisPerformed &&
                target.EffectiveAccessResult != null;

            // 실제 실행 대상과의 동일성이 입증되지 않았으므로
            // 위험 판정의 필수 증거로 사용하지 않음
            result.Evidence.Add(new IntegratedRiskEvidence
            {
                Kind =
                    IntegratedRiskEvidenceKind.SupplementalResourceAcl,

                Source =
                    IntegratedRiskEvidenceSource.AclAnalysis,

                Status =
                    IntegratedRiskEvidenceStatus.InsufficientEvidence,

                Reason =
                    $"보조 ACL 관측: Inspection={target.Status}, " +
                    $"StaticAcl={staticAcl}, " +
                    $"EffectiveAccess={effectiveAccess}. " +
                    "실제 고권한 실행 대상과의 동일성은 미검증 상태입니다.",

                MsiPath = result.MsiPath,
                ProductCode = result.ProductCode,
                ActionName = result.ActionName,
                TargetPath = normalizedPath,

                SourceReference = "SupplementalResourceAcl",

                PackageIdentityLinked = false,
                ActionIdentityLinked = false,
                TargetIdentityLinked = false,

                IsEstimatedPath = true,
                IsHistoricalEvidence = false,
                IsRequired = false
            });
        }
    }

    private static void EvaluateAccess(
        IntegratedRiskActionResult result,
        CustomActionAclTargetResult target,
        string expectedPath)
    {
        var access = target.EffectiveAccessResult;

        if (!target.EffectiveAccessAnalysisPerformed ||
            access == null)
        {
            result.Limitations.Add(
                "동일 대상의 상세 유효 접근 검사 결과가 없습니다.");

            return;
        }

        if (access.FileContentModified ||
            access.FileCreated ||
            access.DirectoryCreated ||
            access.ObjectDeleted ||
            access.ObjectReplaced ||
            access.AclModified ||
            access.OwnershipModified ||
            access.TokenModified)
        {
            Add(
                result,
                IntegratedRiskEvidenceKind.EvidenceConflict,
                IntegratedRiskEvidenceSource.EffectiveAccess,
                IntegratedRiskEvidenceStatus.Invalid,
                expectedPath,
                "",
                false,
                "상세 접근 검사에서 변경 관련 상태가 보고되었습니다.");

            return;
        }

        var pathStatus =
            IntegratedRiskIdentityMatcher.ComparePath(
                expectedPath,
                access.TargetPath);

        if (pathStatus != IntegratedRiskEvidenceStatus.Satisfied ||
            !access.TargetValidated ||
            access.ObjectKind != AclObjectKind.File)
        {
            Add(
                result,
                IntegratedRiskEvidenceKind.TargetIdentityLinked,
                IntegratedRiskEvidenceSource.EffectiveAccess,
                pathStatus == IntegratedRiskEvidenceStatus.Satisfied
                    ? IntegratedRiskEvidenceStatus.InsufficientEvidence
                    : pathStatus,
                expectedPath,
                "",
                false,
                "상세 접근 검사 대상의 연관성을 확인할 수 없습니다.");

            return;
        }

        var token = access.TokenResult;
        var groups = access.GroupResult;

        // 동일 접근 검사 결과에서 파생된 증거의 연결 식별자
        // 원본 로그 ID나 증거 진위 검증을 의미하지 않음
        string observationId = Guid.NewGuid().ToString("N");

        bool contextCandidate =
            access.ContextVerified &&
            access.StandardUserCandidate &&
            token != null &&
            groups != null &&
            token.Status == WindowsTokenAnalysisStatus.Completed &&
            groups.Status == WindowsTokenGroupAnalysisStatus.Completed &&
            token.IdentityVerified &&
            token.TokenTypeVerified &&
            token.ElevationVerified &&
            token.ElevationTypeVerified &&
            token.IntegrityVerified &&
            groups.IdentityVerified &&
            groups.TokenGroupMembershipVerified &&
            token.IsAdministrator == false &&
            token.IsSystem == false &&
            token.IsElevated == false &&
            token.IsStandardUserCandidate &&
            token.TokenKind == WindowsTokenKind.Primary &&
            token.ElevationKind == WindowsTokenElevationKind.Default &&
            token.IntegrityKind == WindowsIntegrityKind.Medium &&
            token.ContextKind ==
                WindowsSecurityContextKind.StandardUserCandidate &&
            !string.IsNullOrWhiteSpace(token.UserSid) &&
            token.UserSid != "S-1-5-18" &&
            string.Equals(
                token.UserSid,
                groups.UserSid,
                StringComparison.OrdinalIgnoreCase);

        // 일반 사용자 후보와 실제 계정 유형 확정을 구분
        bool standardAccountVerified =
            contextCandidate &&
            access.StandardUserAccountVerified &&
            token!.StandardUserAccountVerified;

        var contextStatus =
            standardAccountVerified
                ? IntegratedRiskEvidenceStatus.Satisfied
                : IntegratedRiskEvidenceStatus.InsufficientEvidence;

        if (token?.IsAdministrator == true ||
            token?.IsSystem == true ||
            token?.IsElevated == true)
        {
            contextStatus =
                IntegratedRiskEvidenceStatus.NotSatisfied;
        }

        Add(
            result,
            IntegratedRiskEvidenceKind.StandardUserContext,
            IntegratedRiskEvidenceSource.EffectiveAccess,
            contextStatus,
            expectedPath,
            observationId,
            true,
            standardAccountVerified
                ? "일반 사용자 계정 및 접근 검사 환경이 확인되었습니다."
                : contextCandidate
                    ? "일반 사용자 토큰 후보입니다. 계정 유형 확정은 별도 검증이 필요합니다."
                    : "일반 사용자 접근 검사 환경이 충분히 확인되지 않았습니다.");

        if (!contextCandidate ||
            (access.Status != DetailedEffectiveAccessStatus.Completed &&
             access.Status != DetailedEffectiveAccessStatus.Partial))
        {
            return;
        }

        // 동일 권한의 중복 결과를 독립 증거로 집계하지 않음
        var writes = access.Permissions
            .Where(x => x.Permission == AclPermissionKind.WriteData)
            .ToList();

        if (writes.Count != 1)
        {
            Add(
                result,
                IntegratedRiskEvidenceKind.EffectiveWriteAccess,
                IntegratedRiskEvidenceSource.EffectiveAccess,
                IntegratedRiskEvidenceStatus.InsufficientEvidence,
                expectedPath,
                observationId,
                true,
                "단일 쓰기 접근 관측값을 확인할 수 없습니다.");

            return;
        }

        var write = writes[0];

        var writeStatus =
            IntegratedRiskEvidenceStatus.InsufficientEvidence;

        if (write.AccessAttempted &&
            write.EvidenceKind == DetailedAccessEvidenceKind.FileOpen)
        {
            if (write.Status == FileAccessStatus.Allowed &&
                write.AccessVerified)
            {
                writeStatus =
                    IntegratedRiskEvidenceStatus.Satisfied;
            }
            else if (write.Status == FileAccessStatus.Denied)
            {
                writeStatus =
                    IntegratedRiskEvidenceStatus.AccessRestricted;
            }
        }

        // 기존 접근 검사와 상세 접근 검사의 관측 차이 확인
        bool previousAllowed = result.Evidence.Any(x =>
            x.Kind == IntegratedRiskEvidenceKind.EffectiveWriteAccess &&
            x.Status == IntegratedRiskEvidenceStatus.Satisfied &&
            IntegratedRiskIdentityMatcher.ComparePath(
                expectedPath,
                x.TargetPath) ==
                    IntegratedRiskEvidenceStatus.Satisfied);

        bool previousDenied = result.Evidence.Any(x =>
            x.Kind == IntegratedRiskEvidenceKind.EffectiveWriteAccess &&
            x.Status == IntegratedRiskEvidenceStatus.AccessRestricted &&
            IntegratedRiskIdentityMatcher.ComparePath(
                expectedPath,
                x.TargetPath) ==
                    IntegratedRiskEvidenceStatus.Satisfied);

        if ((previousAllowed &&
             writeStatus == IntegratedRiskEvidenceStatus.AccessRestricted) ||
            (previousDenied &&
             writeStatus == IntegratedRiskEvidenceStatus.Satisfied))
        {
            Add(
                result,
                IntegratedRiskEvidenceKind.EvidenceConflict,
                IntegratedRiskEvidenceSource.EffectiveAccess,
                IntegratedRiskEvidenceStatus.Conflicting,
                expectedPath,
                observationId,
                true,
                "기존 접근 검사와 상세 접근 검사의 관측값이 달라 추가 검토가 필요합니다.");
        }

        Add(
            result,
            IntegratedRiskEvidenceKind.EffectiveWriteAccess,
            IntegratedRiskEvidenceSource.EffectiveAccess,
            writeStatus,
            expectedPath,
            observationId,
            true,
            "기존 비파괴 파일 열기 검사에서 수집된 쓰기 접근 관측값입니다.");

        result.Limitations.Add(
            "상세 접근 검사의 연결 ID는 통합 평가에서 생성한 참조 ID이며 원본 증거의 진위를 보장하지 않습니다.");

        result.Limitations.Add(
            "복합 쓰기 접근 검사 결과는 개별 Windows 접근 권한의 완전한 검증과 구분합니다.");
    }

    private static void Add(
        IntegratedRiskActionResult result,
        IntegratedRiskEvidenceKind kind,
        IntegratedRiskEvidenceSource source,
        IntegratedRiskEvidenceStatus status,
        string targetPath,
        string observationId,
        bool linked,
        string reason)
    {
        result.Evidence.Add(new IntegratedRiskEvidence
        {
            Kind = kind,
            Source = source,
            Status = status,
            Reason = reason,

            MsiPath = result.MsiPath,
            ProductCode = result.ProductCode,
            ActionName = result.ActionName,
            TargetPath = targetPath,

            SourceEvidenceId = observationId,
            SourceReference = "DetailedAclResult",

            // 기존 분석 결과 내부의 연결 관계만 의미
            PackageIdentityLinked = linked,
            ActionIdentityLinked = linked,
            TargetIdentityLinked = linked,

            IsHistoricalEvidence = false,
            IsEstimatedPath = false,
            IsRequired = false
        });
    }
}
