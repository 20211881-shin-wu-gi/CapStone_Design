using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

// 속성 설정과 실행 Action 사이의 정적 연결 정보
public sealed class CustomActionPropertyLinkInfo
{
    public string SetterAction { get; set; } = "";
    public string ConsumerAction { get; set; } = "";
    public string PropertyName { get; set; } = "";
    internal string SetterValue { get; set; } = "";
    public string LinkKind { get; set; } = "";

    public string SequenceTable { get; set; } = "";
    public int? SetterSequence { get; set; }
    public int? ConsumerSequence { get; set; }

    public string SequenceStatus { get; set; } = "";

    public bool ConditionTextMatches { get; set; }

    // 정적 연결만으로 실제 데이터 전달을 확정하지 않음
    public bool RuntimeAssignmentVerified => false;
    public bool RuntimeDataTransferVerified => false;
    public bool RuntimeExecutionVerified => false;
    public bool RuntimeVerificationRequired => true;
}

// Type 51 속성 설정 Action 연결 분석기
public static class CustomActionPropertyLinkAnalyzer
{
    private static readonly Regex ReferencePattern =
        new(@"\[([A-Za-z_][A-Za-z0-9_.]*)\]",
            RegexOptions.CultureInvariant);

    public static void Attach(
        List<CustomActionInfo> actions)
    {
        ArgumentNullException.ThrowIfNull(actions);

        // 중복 분석을 방지하기 위해 기존 연결 초기화
        foreach (var action in actions)
            action.PropertyLinks.Clear();

        // 즉시 실행되는 Type 51 속성 설정 Action 인덱스
        var setters = actions
            .Where(a =>
                (a.Type & 0x3F) == 51 &&
                (a.Type & 0x400) == 0 &&
                !string.IsNullOrWhiteSpace(a.Source))
            .ToLookup(
                a => a.Source,
                StringComparer.Ordinal);

        foreach (var consumer in actions)
        {
            int baseType = consumer.Type & 0x3F;

            // 현재 지원하는 실행 유형
            if (baseType is not (1 or 2 or 17 or 18 or 34 or 50))
                continue;

            var references = new HashSet<string>(
                StringComparer.Ordinal);

            // DLL 진입점과 실행 인자를 구분
            if (baseType is not (1 or 17))
            {
                foreach (Match match in
                    ReferencePattern.Matches(
                        consumer.Target ?? ""))
                {
                    references.Add(
                        match.Groups[1].Value);
                }
            }

            // Type 50의 Source는 실행 파일 속성 이름
            if (baseType == 50 &&
                !string.IsNullOrWhiteSpace(consumer.Source))
            {
                references.Add(consumer.Source);
            }

            foreach (string property in references)
            {
                foreach (var setter in setters[property])
                {
                    AddLinks(
                        setter,
                        consumer,
                        property,
                        "PropertyReference");
                }
            }

            // 지연 실행 DLL의 CustomActionData 연결 후보
            if (baseType is 1 or 17 &&
                (consumer.Type & 0x400) != 0 &&
                (consumer.Type & 0x300) != 0x300)
            {
                foreach (var setter in setters[consumer.Action])
                {
                    AddLinks(
                        setter,
                        consumer,
                        consumer.Action,
                        "CustomActionData");
                }
            }
        }
    }

    private static void AddLinks(
        CustomActionInfo setter,
        CustomActionInfo consumer,
        string property,
        string kind)
    {
        bool commonSequence = false;

        foreach (var s in setter.SequenceEntries)
        {
            foreach (var c in consumer.SequenceEntries)
            {
                if (!string.Equals(
                    s.TableName,
                    c.TableName,
                    StringComparison.Ordinal))
                {
                    continue;
                }

                commonSequence = true;

                string status;

                if (s.Sequence <= 0 || c.Sequence <= 0)
                    status = "UnknownOrder";
                else if (s.Sequence < c.Sequence)
                    status = "SetterBeforeConsumer";
                else if (s.Sequence == c.Sequence)
                    status = "SameSequencePosition";
                else
                    status = "SetterAfterConsumer";

                consumer.PropertyLinks.Add(
                    new CustomActionPropertyLinkInfo
                    {
                        SetterAction = setter.Action,
                        ConsumerAction = consumer.Action,
                        PropertyName = property,
                        SetterValue = setter.Target,
                        LinkKind = kind,

                        SequenceTable = s.TableName,
                        SetterSequence = s.Sequence,
                        ConsumerSequence = c.Sequence,

                        SequenceStatus = status,

                        // 조건 문자열 일치 여부만 확인
                        ConditionTextMatches = string.Equals(
                            s.Condition,
                            c.Condition,
                            StringComparison.Ordinal)
                    });
            }
        }

        // 동일 Sequence가 없더라도 연결 후보는 보존
        if (!commonSequence)
        {
            consumer.PropertyLinks.Add(
                new CustomActionPropertyLinkInfo
                {
                    SetterAction = setter.Action,
                    ConsumerAction = consumer.Action,
                    PropertyName = property,
                        SetterValue = setter.Target,
                    LinkKind = kind,
                    SequenceStatus = "NoCommonSequence"
                });
        }
    }
}