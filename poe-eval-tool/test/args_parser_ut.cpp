/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "args/args_parser.h"

#include <gtest/gtest.h>

#include <string>
#include <variant>
#include <vector>

namespace intel::dcap::poe::eval {

namespace {

std::variant<ExitCode, ParsedArgs> run_parse(const std::vector<std::string>& args) {
    std::vector<const char*> argv;
    argv.reserve(args.size());
    for (const auto& arg : args) {
        argv.push_back(arg.c_str());
    }

    return parse_args(static_cast<int>(argv.size()), argv.data());
}

}  // namespace

TEST(ArgsParserUT, HelpFlag_ReturnsSuccess) {
    const auto res = run_parse({"poe-eval-tool", "--help"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(res));
    EXPECT_EQ(std::get<ExitCode>(res), ExitCode::kSuccess);
}

TEST(ArgsParserUT, ShortHelpFlag_ReturnsSuccess) {
    const auto res = run_parse({"poe-eval-tool", "-h"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(res));
    EXPECT_EQ(std::get<ExitCode>(res), ExitCode::kSuccess);
}

TEST(ArgsParserUT, IdOwnerCommand_WithHelpFlag_ReturnsSuccess) {
    const auto res = run_parse({"poe-eval-tool", "id-owner", "--help"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(res));
    EXPECT_EQ(std::get<ExitCode>(res), ExitCode::kSuccess);
}

TEST(ArgsParserUT, IdOwnerCommand_WithShortHelpFlag_ReturnsSuccess) {
    const auto res = run_parse({"poe-eval-tool", "id-owner", "-h"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(res));
    EXPECT_EQ(std::get<ExitCode>(res), ExitCode::kSuccess);
}

TEST(ArgsParserUT, PrintCommand_WithHelpFlag_ReturnsSuccess) {
    const auto res = run_parse({"poe-eval-tool", "print", "--help"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(res));
    EXPECT_EQ(std::get<ExitCode>(res), ExitCode::kSuccess);
}

TEST(ArgsParserUT, PrintCommand_WithShortHelpFlag_ReturnsSuccess) {
    const auto res = run_parse({"poe-eval-tool", "print", "-h"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(res));
    EXPECT_EQ(std::get<ExitCode>(res), ExitCode::kSuccess);
}

TEST(ArgsParserUT, PrintCommand_SelectsPrintCommand) {
    const auto res = run_parse({"poe-eval-tool", "print", "input.bin"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kPrint);
    EXPECT_EQ(opts.print.inputFile, "input.bin");
    EXPECT_FALSE(opts.print.type.has_value());
    EXPECT_FALSE(opts.print.json);
}

TEST(ArgsParserUT, PrintCommand_WithShortTypeFlag_IsAccepted) {
    const auto res = run_parse({"poe-eval-tool", "print", "input.bin", "-t", "quote"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kPrint);
    EXPECT_EQ(opts.print.inputFile, "input.bin");
    EXPECT_TRUE(opts.print.type.has_value());
    EXPECT_EQ(*opts.print.type, "quote");
    EXPECT_FALSE(opts.print.json);
}

TEST(ArgsParserUT, PrintCommand_WithLongTypeFlag_IsAccepted) {
    const auto res = run_parse({"poe-eval-tool", "print", "input.bin", "--type", "poe"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kPrint);
    EXPECT_EQ(opts.print.inputFile, "input.bin");
    EXPECT_TRUE(opts.print.type.has_value());
    EXPECT_EQ(*opts.print.type, "poe");
    EXPECT_FALSE(opts.print.json);
}

TEST(ArgsParserUT, PrintCommand_WithShortJsonFlag_IsAccepted) {
    const auto res = run_parse({"poe-eval-tool", "print", "input.bin", "-j"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kPrint);
    EXPECT_EQ(opts.print.inputFile, "input.bin");
    EXPECT_FALSE(opts.print.type.has_value());
    EXPECT_TRUE(opts.print.json);
}

TEST(ArgsParserUT, PrintCommand_WithLongJsonFlag_IsAccepted) {
    const auto res = run_parse({"poe-eval-tool", "print", "input.bin", "--json"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kPrint);
    EXPECT_EQ(opts.print.inputFile, "input.bin");
    EXPECT_FALSE(opts.print.type.has_value());
    EXPECT_TRUE(opts.print.json);
}

TEST(ArgsParserUT, IdOwnerCommand_SelectsIdOwnerCommand) {
    const auto res = run_parse({"poe-eval-tool", "id-owner", "-p", "p.bin", "-r", "q.bin"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kIdOwner);
    EXPECT_EQ(opts.idOwner.poe, "p.bin");
    EXPECT_EQ(opts.idOwner.referenceQuote, "q.bin");
    EXPECT_FALSE(opts.idOwner.poeTrustAnchor.has_value());
    EXPECT_FALSE(opts.idOwner.verificationTimestamp.has_value());
    EXPECT_FALSE(opts.idOwner.certOut.has_value());
    EXPECT_FALSE(opts.idOwner.noChainOut);
    EXPECT_FALSE(opts.idOwner.json);
    EXPECT_FALSE(opts.idOwner.config.has_value());
    EXPECT_FALSE(opts.idOwner.noCheckKid);
}

TEST(ArgsParserUT, IdOwnerCommand_WithNoCheckKidFlag_IsAccepted) {
    const auto res = run_parse({"poe-eval-tool", "id-owner", "-p", "p.bin", "-r", "q.bin", "--no-check-kid"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kIdOwner);
    EXPECT_EQ(opts.idOwner.poe, "p.bin");
    EXPECT_EQ(opts.idOwner.referenceQuote, "q.bin");
    EXPECT_TRUE(opts.idOwner.noCheckKid);
}

TEST(ArgsParserUT, IdOwnerCommand_WithLongRequiredFlags_IsAccepted) {
    const auto res = run_parse({"poe-eval-tool", "id-owner", "--poe", "p.bin", "--reference-quote", "q.bin"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kIdOwner);
    EXPECT_EQ(opts.idOwner.poe, "p.bin");
    EXPECT_EQ(opts.idOwner.referenceQuote, "q.bin");
    EXPECT_FALSE(opts.idOwner.poeTrustAnchor.has_value());
    EXPECT_FALSE(opts.idOwner.verificationTimestamp.has_value());
    EXPECT_FALSE(opts.idOwner.certOut.has_value());
    EXPECT_FALSE(opts.idOwner.noChainOut);
    EXPECT_FALSE(opts.idOwner.json);
    EXPECT_FALSE(opts.idOwner.config.has_value());
}

TEST(ArgsParserUT, IdOwnerCommand_WithShortTrustAnchorFlag_IsAccepted) {
    const auto res = run_parse({"poe-eval-tool", "id-owner", "-p", "p.bin", "-r", "q.bin", "-A", "ta.pem"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kIdOwner);
    EXPECT_EQ(opts.idOwner.poe, "p.bin");
    EXPECT_EQ(opts.idOwner.referenceQuote, "q.bin");
    ASSERT_TRUE(opts.idOwner.poeTrustAnchor.has_value());
    EXPECT_EQ(*opts.idOwner.poeTrustAnchor, "ta.pem");
    EXPECT_FALSE(opts.idOwner.noChainOut);
}

TEST(ArgsParserUT, IdOwnerCommand_WithLongTrustAnchorFlag_IsAccepted) {
    const auto res = run_parse(
        {"poe-eval-tool", "id-owner", "--poe", "p.bin", "--reference-quote", "q.bin", "--poe-trust-anchor", "ta.pem"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kIdOwner);
    EXPECT_EQ(opts.idOwner.poe, "p.bin");
    EXPECT_EQ(opts.idOwner.referenceQuote, "q.bin");
    ASSERT_TRUE(opts.idOwner.poeTrustAnchor.has_value());
    EXPECT_EQ(*opts.idOwner.poeTrustAnchor, "ta.pem");
    EXPECT_FALSE(opts.idOwner.noChainOut);
}

TEST(ArgsParserUT, IdOwnerCommand_WithShortTimestampFlag_IsAccepted) {
    const auto res =
        run_parse({"poe-eval-tool", "id-owner", "-p", "p.bin", "-r", "q.bin", "-T", "2026-01-01T00:00:00Z"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kIdOwner);
    EXPECT_EQ(opts.idOwner.poe, "p.bin");
    EXPECT_EQ(opts.idOwner.referenceQuote, "q.bin");
    ASSERT_TRUE(opts.idOwner.verificationTimestamp.has_value());
    EXPECT_EQ(*opts.idOwner.verificationTimestamp, "2026-01-01T00:00:00Z");
}

TEST(ArgsParserUT, IdOwnerCommand_WithLongTimestampFlag_IsAccepted) {
    const auto res = run_parse({"poe-eval-tool", "id-owner", "--poe", "p.bin", "--reference-quote", "q.bin",
                                "--verification-timestamp", "2026-01-01T00:00:00Z"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kIdOwner);
    EXPECT_EQ(opts.idOwner.poe, "p.bin");
    EXPECT_EQ(opts.idOwner.referenceQuote, "q.bin");
    ASSERT_TRUE(opts.idOwner.verificationTimestamp.has_value());
    EXPECT_EQ(*opts.idOwner.verificationTimestamp, "2026-01-01T00:00:00Z");
}

TEST(ArgsParserUT, IdOwnerCommand_WithShortCertOutFlag_IsAccepted) {
    const auto res = run_parse({"poe-eval-tool", "id-owner", "-p", "p.bin", "-r", "q.bin", "-o", "chain.pem"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kIdOwner);
    EXPECT_EQ(opts.idOwner.poe, "p.bin");
    EXPECT_EQ(opts.idOwner.referenceQuote, "q.bin");
    ASSERT_TRUE(opts.idOwner.certOut.has_value());
    EXPECT_EQ(*opts.idOwner.certOut, "chain.pem");
}

TEST(ArgsParserUT, IdOwnerCommand_WithLongCertOutFlag_IsAccepted) {
    const auto res = run_parse(
        {"poe-eval-tool", "id-owner", "--poe", "p.bin", "--reference-quote", "q.bin", "--cert-out", "chain.pem"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kIdOwner);
    EXPECT_EQ(opts.idOwner.poe, "p.bin");
    EXPECT_EQ(opts.idOwner.referenceQuote, "q.bin");
    ASSERT_TRUE(opts.idOwner.certOut.has_value());
    EXPECT_EQ(*opts.idOwner.certOut, "chain.pem");
}

TEST(ArgsParserUT, IdOwnerCommand_WithShortJsonFlag_IsAccepted) {
    const auto res = run_parse({"poe-eval-tool", "id-owner", "-p", "p.bin", "-r", "q.bin", "-j"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kIdOwner);
    EXPECT_EQ(opts.idOwner.poe, "p.bin");
    EXPECT_EQ(opts.idOwner.referenceQuote, "q.bin");
    EXPECT_TRUE(opts.idOwner.json);
}

TEST(ArgsParserUT, IdOwnerCommand_WithLongJsonFlag_IsAccepted) {
    const auto res = run_parse({"poe-eval-tool", "id-owner", "--poe", "p.bin", "--reference-quote", "q.bin", "--json"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kIdOwner);
    EXPECT_EQ(opts.idOwner.poe, "p.bin");
    EXPECT_EQ(opts.idOwner.referenceQuote, "q.bin");
    EXPECT_TRUE(opts.idOwner.json);
}

TEST(ArgsParserUT, IdOwnerCommand_WithShortVerboseFlag_IsAccepted) {
    const auto res = run_parse({"poe-eval-tool", "id-owner", "-p", "p.bin", "-r", "q.bin", "-v"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kIdOwner);
    EXPECT_EQ(opts.idOwner.poe, "p.bin");
    EXPECT_EQ(opts.idOwner.referenceQuote, "q.bin");
    EXPECT_EQ(opts.verbosityLevel, 1);
}

TEST(ArgsParserUT, IdOwnerCommand_WithLongVerboseFlag_IsAccepted) {
    const auto res =
        run_parse({"poe-eval-tool", "id-owner", "--poe", "p.bin", "--reference-quote", "q.bin", "--verbose"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kIdOwner);
    EXPECT_EQ(opts.idOwner.poe, "p.bin");
    EXPECT_EQ(opts.idOwner.referenceQuote, "q.bin");
    EXPECT_EQ(opts.verbosityLevel, 1);
}

TEST(ArgsParserUT, IdOwnerCommand_WithConfigFlag_IsAccepted) {
    const auto res =
        run_parse({"poe-eval-tool", "id-owner", "--poe", "p.bin", "--reference-quote", "q.bin", "--config", "cfg.yml"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kIdOwner);
    EXPECT_EQ(opts.idOwner.poe, "p.bin");
    EXPECT_EQ(opts.idOwner.referenceQuote, "q.bin");
    ASSERT_TRUE(opts.idOwner.config.has_value());
    EXPECT_EQ(*opts.idOwner.config, "cfg.yml");
}

TEST(ArgsParserUT, IdOwnerCommand_CertOutAndNoChainOut_ReturnsUsageError) {
    const auto res =
        run_parse({"poe-eval-tool", "id-owner", "-p", "p.bin", "-r", "q.bin", "-o", "chain.pem", "--no-chain-out"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(res));
    EXPECT_EQ(std::get<ExitCode>(res), ExitCode::kInputFailure);
}

TEST(ArgsParserUT, IdOwnerCommand_NoChainOutWithoutTrustAnchor_ReturnsUsageError) {
    const auto res = run_parse({"poe-eval-tool", "id-owner", "-p", "p.bin", "-r", "q.bin", "--no-chain-out"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(res));
    EXPECT_EQ(std::get<ExitCode>(res), ExitCode::kInputFailure);
}

TEST(ArgsParserUT, MissingPrintInputFile_ReturnsUsageError) {
    const auto res = run_parse({"poe-eval-tool", "print"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(res));
    EXPECT_EQ(std::get<ExitCode>(res), ExitCode::kInputFailure);
}

TEST(ArgsParserUT, MissingIdOwnerPoeFile_ReturnsUsageError) {
    const auto res = run_parse({"poe-eval-tool", "id-owner", "-r", "q.bin"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(res));
    EXPECT_EQ(std::get<ExitCode>(res), ExitCode::kInputFailure);
}

TEST(ArgsParserUT, MissingIdOwnerReferenceQuote_ReturnsUsageError) {
    const auto res = run_parse({"poe-eval-tool", "id-owner", "-p", "p.bin"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(res));
    EXPECT_EQ(std::get<ExitCode>(res), ExitCode::kInputFailure);
}

TEST(ArgsParserUT, PrintWithUnknownSubcommandArgument_ReturnsUsageError) {
    const auto res = run_parse({"poe-eval-tool", "print", "input.bin", "--does-not-exist"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(res));
    EXPECT_EQ(std::get<ExitCode>(res), ExitCode::kInputFailure);
}

TEST(ArgsParserUT, IdOwnerWithUnknownSubcommandArgument_ReturnsUsageError) {
    const auto res = run_parse({
        "poe-eval-tool",
        "id-owner",
        "--poe",
        "p.bin",
        "-r",
        "q.bin",
        "--does-not-exist",
    });
    ASSERT_TRUE(std::holds_alternative<ExitCode>(res));
    EXPECT_EQ(std::get<ExitCode>(res), ExitCode::kInputFailure);
}

TEST(ArgsParserUT, SingleVerbosityFlag_EnablesInfoVerbosity) {
    const auto res = run_parse({"poe-eval-tool", "print", "input.bin", "-v"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kPrint);
    EXPECT_EQ(opts.print.inputFile, "input.bin");
    EXPECT_EQ(opts.verbosityLevel, 1);
}

TEST(ArgsParserUT, DoubleVerbosityFlag_EnablesDebugVerbosity) {
    const auto res = run_parse({"poe-eval-tool", "print", "input.bin", "-vv"});
    ASSERT_TRUE(std::holds_alternative<ParsedArgs>(res));
    const auto& opts = std::get<ParsedArgs>(res);

    EXPECT_EQ(opts.command, Command::kPrint);
    EXPECT_EQ(opts.print.inputFile, "input.bin");
    EXPECT_EQ(opts.verbosityLevel, 2);
}

TEST(ArgsParserUT, UnknownFlag_ReturnsUsageError) {
    const auto res = run_parse({"poe-eval-tool", "--does-not-exist"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(res));
    EXPECT_EQ(std::get<ExitCode>(res), ExitCode::kInputFailure);
}

TEST(ArgsParserUT, UnknownCommand_ReturnsUsageError) {
    const auto res = run_parse({"poe-eval-tool", "not-a-command"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(res));
    EXPECT_EQ(std::get<ExitCode>(res), ExitCode::kInputFailure);
}

}  // namespace intel::dcap::poe::eval
