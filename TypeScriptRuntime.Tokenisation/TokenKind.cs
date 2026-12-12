namespace TypeScriptRuntime.Tokenisation;

/// <summary>
/// All token kinds produced by <see cref="Tokeniser"/> (TR-001). Every reserved
/// and contextual keyword is its own <c>Keyword{NamePascal}</c> kind — never
/// <see cref="Identifier"/> — matching how production TS scanners emit distinct
/// keyword tokens and let the parser (TR-004) accept them in identifier
/// positions. A declarative registry is TR-003's concern.
/// </summary>
public enum TokenKind
{
    EndOfFile,
    Identifier,

    // Reserved keywords
    KeywordBreak, KeywordCase, KeywordCatch, KeywordClass, KeywordConst,
    KeywordContinue, KeywordDebugger, KeywordDefault, KeywordDelete, KeywordDo,
    KeywordElse, KeywordExport, KeywordExtends, KeywordFalse, KeywordFinally,
    KeywordFor, KeywordFunction, KeywordIf, KeywordImport, KeywordIn,
    KeywordInstanceOf, KeywordNew, KeywordNull, KeywordReturn, KeywordSuper,
    KeywordSwitch, KeywordThis, KeywordThrow, KeywordTrue, KeywordTry,
    KeywordTypeOf, KeywordVar, KeywordVoid, KeywordWhile, KeywordWith,
    KeywordLet, KeywordStatic, KeywordYield, KeywordAwait,

    // TypeScript / contextual keywords (also distinct tokens, per scanner design)
    KeywordAbstract,
    KeywordAs, KeywordAssert, KeywordAsserts, KeywordAsync, KeywordDeclare,
    KeywordEnum, KeywordFrom, KeywordGet, KeywordImplements, KeywordInfer,
    KeywordInterface, KeywordIntrinsic, KeywordIs, KeywordKeyOf,
    KeywordNamespace, KeywordOf, KeywordPackage, KeywordPrivate,
    KeywordProtected, KeywordPublic, KeywordReadonly, KeywordSatisfies,
    KeywordSet, KeywordType, KeywordConstructor, KeywordOverride, KeywordOut,
    KeywordAccessor, KeywordAny, KeywordUnknown, KeywordNever, KeywordString,
    KeywordNumber, KeywordBoolean, KeywordObject, KeywordSymbol,
    KeywordBigInt, KeywordUndefined, KeywordUnique, KeywordGlobal,
    KeywordModule, KeywordRequire,

    // Literals
    NumericLiteral, StringLiteral,
    TemplateHead, TemplateMiddle, TemplateTail,
    RegularExpressionLiteral,

    // Punctuators and operators
    LeftBrace, RightBrace, LeftParen, RightParen, LeftBracket, RightBracket,
    Dot, Ellipsis, Semicolon, Comma,
    LessThan, GreaterThan, LessThanOrEqual, GreaterThanOrEqual,
    ShiftLeft, ShiftRight, ShiftRightUnsigned,
    EqualsEquals, NotEquals, StrictEquals, StrictNotEquals,
    Plus, Minus, Star, Slash, Percent, StarStar, PlusPlus, MinusMinus,
    BitAnd, BitOr, BitXor, Not, BitNot, LogicAnd, LogicOr, NullCoalescing,
    Question, Colon, Assign,
    PlusAssign, MinusAssign, StarAssign, SlashAssign, PercentAssign, StarStarAssign,
    ShiftLeftAssign, ShiftRightAssign, ShiftRightUnsignedAssign,
    BitAndAssign, BitOrAssign, BitXorAssign,
    LogicAndAssign, LogicOrAssign, NullCoalescingAssign,
    Arrow, QuestionDot, At,

    // JSX
    JsxText,
}
