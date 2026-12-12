namespace TypeScriptRuntime.CodeGeneration.Tests;

internal sealed record DecodedInstruction(int Offset, int Length, string Mnemonic);

/// <summary>
/// Minimal length decoder for exactly the instruction forms the Windows x64
/// backend emits (TR-012-C): legacy/REX prefixes, one- and two-byte opcodes,
/// ModRM/SIB/displacement forms used ([rsp+disp32], register-direct), and the
/// immediate/relative fields those forms carry. Unknown opcodes fail loudly
/// instead of guessing lengths, so a decode that consumes the whole buffer
/// proves every emitted byte belongs to a valid instruction in the subset.
/// </summary>
internal static class X64SubsetDecoder
{
    public static List<DecodedInstruction> Decode(byte[] bytes)
    {
        var result = new List<DecodedInstruction>();
        int pos = 0;
        while (pos < bytes.Length)
        {
            int start = pos;
            bool hasRexW = false;
            while (pos < bytes.Length && IsPrefix(bytes[pos]))
            {
                if (bytes[pos] is >= 0x40 and <= 0x4F) hasRexW = (bytes[pos] & 8) != 0;
                pos++;
            }
            if (pos >= bytes.Length) throw new InvalidDataException($"Truncated instruction at offset {start}.");

            byte opcode = bytes[pos++];
            string mnemonic;
            int immediate = 0;
            bool hasModrm = false;
            if (opcode == 0x0F)
            {
                byte opcode2 = bytes[pos++];
                if (opcode2 == 0x0B) { mnemonic = "ud2"; }
                else if (opcode2 is >= 0x80 and <= 0x8F) { mnemonic = "jcc"; immediate = 4; }
                else if (opcode2 is >= 0x90 and <= 0x9F) { mnemonic = "setcc"; hasModrm = true; }
                else
                {
                    mnemonic = opcode2 switch
                    {
                        0x10 => "movsd", 0x11 => "movsd", 0x58 => "addsd", 0x59 => "mulsd",
                        0x5C => "subsd", 0x5F => "divsd", 0x2F => "comisd", 0x57 => "xorpd",
                        0x6E => "movq", 0x7E => "movq", 0xAF => "imul",
                        _ => throw new InvalidDataException($"Unknown two-byte opcode 0F {opcode2:X2} at offset {start}."),
                    };
                    hasModrm = true;
                }
            }
            else
            {
                switch (opcode)
                {
                    case 0x55: mnemonic = "push"; break;
                    case 0xC9: mnemonic = "leave"; break;
                    case 0xC3: mnemonic = "ret"; break;
                    case 0x99: mnemonic = "cqo"; break;
                    case 0xE8: mnemonic = "call"; immediate = 4; break;
                    case 0xE9: mnemonic = "jmp"; immediate = 4; break;
                    case >= 0xB8 and <= 0xBF: mnemonic = "mov imm"; immediate = hasRexW ? 8 : 4; break;
                    case 0xC7: mnemonic = "mov imm32"; hasModrm = true; immediate = 4; break;
                    case 0x83: mnemonic = "alu imm8"; hasModrm = true; immediate = 1; break;
                    case 0x81: mnemonic = "alu imm32"; hasModrm = true; immediate = 4; break;
                    case 0xFF: mnemonic = "call [mem]"; hasModrm = true; break;
                    case 0xA4: mnemonic = "rep movsb"; break;
                    case 0xA6: mnemonic = "repe cmpsb"; break;
                    case 0x8D: mnemonic = "lea"; hasModrm = true; break;
                    case 0x01 or 0x09 or 0x21 or 0x29 or 0x31 or 0x39 or 0x3B or 0x85 or 0x89 or 0x8B or 0xD3 or 0xF7:
                        mnemonic = $"alu {opcode:X2}"; hasModrm = true; break;
                    default:
                        throw new InvalidDataException($"Unknown opcode {opcode:X2} at offset {start}.");
                }
            }

            if (hasModrm)
            {
                if (pos >= bytes.Length) throw new InvalidDataException($"Truncated ModRM at offset {start}.");
                byte modrm = bytes[pos++];
                int mod = modrm >> 6;
                int rm = modrm & 7;
                if (mod != 3 && rm == 4)
                {
                    byte sib = bytes[pos++];
                    int baseReg = sib & 7;
                    if (mod == 0 && baseReg == 5) pos += 4;
                    else if (mod == 1) pos += 1;
                    else if (mod == 2) pos += 4;
                }
                else if (mod == 0 && rm == 5) pos += 4;
                else if (mod == 1) pos += 1;
                else if (mod == 2) pos += 4;
            }

            pos += immediate;
            if (pos > bytes.Length)
                throw new InvalidDataException($"Instruction at offset {start} overruns the buffer.");
            result.Add(new DecodedInstruction(start, pos - start, mnemonic));
        }
        return result;
    }

    private static bool IsPrefix(byte b) => b is 0xF2 or 0xF3 or 0x66 || (b >= 0x40 && b <= 0x4F);
}
