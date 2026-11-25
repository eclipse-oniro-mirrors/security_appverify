/*
 * Copyright (C) 2021 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "hap_verify_test.h"

#include <fcntl.h>
#include <fstream>
#include <string>
#include <unistd.h>

#include <gtest/gtest.h>

#include "parameters.h"

#include "init/trusted_root_ca.h"
#include "interfaces/hap_verify.h"
#include "interfaces/hap_verify_result.h"

#include "hap_cert_verify_openssl_utils_test.h"
#include "test_const.h"
#include "test_hap_file_data.h"

using namespace testing::ext;
using namespace OHOS::Security::Verify;
namespace {
const char* ENABLE_DEBUG_MODE_PARMA = "param.bms.test.enable_debug_mode";
const char* TRUE = "true";
const char* FALSE = "false";

const std::string TEST_DISTRIBUTION_CERT =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIB6zCCAZCgAwIBAgIUehyrXgC2UXZeRqH0Pgn20i1RnM4wCgYIKoZIzj0EAwIw\n"
    "QTELMAkGA1UEBhMCQ04xEDAOBgNVBAoMB1Rlc3RPcmcxDzANBgNVBAsMBlRlc3RP\n"
    "VTEPMA0GA1UEAwwGVGVzdENOMB4XDTI2MDYyOTA2MTUyOFoXDTM2MDYyNjA2MTUy\n"
    "OFowQTELMAkGA1UEBhMCQ04xEDAOBgNVBAoMB1Rlc3RPcmcxDzANBgNVBAsMBlRl\n"
    "c3RPVTEPMA0GA1UEAwwGVGVzdENOMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n"
    "qw4PQAlqRsCUtjG4h+ORBSU7Oi/0fZbsEPgKaXy+dXFwlFmUbhrOPGmSbA9MOZhE\n"
    "ZXPotipfM1NnudPJf8/+XqNmMGQwCwYDVR0PBAQDAgeAMB0GA1UdDgQWBBSJHizv\n"
    "HPCFH69U9KIB+kk1zyjc6jAfBgNVHSMEGDAWgBSJHizvHPCFH69U9KIB+kk1zyjc\n"
    "6jAVBgwrBgEEAY9bAoJ4AQgEBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQCjSpux\n"
    "Kc82wDZUe/fO4udfCFHvxCTYLu51swaoc0sYUAIhALhAUS53eM+tOaJZicYOSI3n\n"
    "FA2WW/MrrEWHMNE/jqCx\n"
    "-----END CERTIFICATE-----\n";

const std::string BuildProvisionJson(const std::string& cert)
{
    return "{"
        "\"version-code\": 1,"
        "\"version-name\": \"1.0\","
        "\"uuid\": \"test-uuid\","
        "\"app-distribution-type\": \"app_gallery\","
        "\"bundle-info\": {"
        "\"developer-id\": \"test-developer\","
        "\"distribution-certificate\": \"" + cert + "\""
        "}"
        "}";
}

const std::string TEST_VALID_PROVISION_JSON = BuildProvisionJson(TEST_DISTRIBUTION_CERT);
const std::string TEST_INVALID_CERT_PROVISION_JSON = BuildProvisionJson("invalid certificate");
const std::string TEST_EMPTY_CERT_PROVISION_JSON = BuildProvisionJson("");

class HapVerifyTest : public testing::Test {
public:
    static void SetUpTestCase(void);

    static void TearDownTestCase(void);

    void SetUp();

    void TearDown();
};

void HapVerifyTest::SetUpTestCase(void)
{
    OHOS::system::SetParameter(ENABLE_DEBUG_MODE_PARMA, TRUE);
}

void HapVerifyTest::TearDownTestCase(void)
{
    OHOS::system::SetParameter(ENABLE_DEBUG_MODE_PARMA, FALSE);
}

void HapVerifyTest::SetUp()
{
}

void HapVerifyTest::TearDown()
{
}

/**
 * @tc.name: HapVerifyTest.HapVerifyEnableDebug001
 * @tc.desc: The static function will return true;
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, HapVerifyEnableDebug001, TestSize.Level0)
{
    ASSERT_TRUE(EnableDebugMode());
}

/**
 * @tc.name: HapVerifyTest.HapVerify001
 * @tc.desc: The static function will return verify result;
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, HapVerify001, TestSize.Level0)
{
    /*
     * @tc.steps: step1. input a invalid path to function of HapVerify.
     * @tc.expected: step1. the return will be FILE_PATH_INVALID.
     */
    HapVerifyResult hapVerifyResult;
    std::string errorFile = "./signed_test.ha";
    int32_t resultCode = HapVerify(errorFile, hapVerifyResult);
    HapVerifyResultCode targetResult = FILE_PATH_INVALID;
    ASSERT_TRUE(resultCode == targetResult);
    std::ofstream appFile;
    appFile.open(errorFile.c_str(), std::ios::binary | std::ios::out | std::ios::trunc);
    ASSERT_TRUE(appFile.is_open());
    appFile.close();
    resultCode = HapVerify(errorFile, hapVerifyResult);
    ASSERT_TRUE(resultCode == targetResult);
    /*
     * @tc.steps: step2. create a hapfile and run HapVerify.
     * @tc.expected: step2. the return will be SIGNATURE_NOT_FOUND.
     */
    std::string rightFile = "./signed.hap";
    std::ofstream hapFile;
    hapFile.open(rightFile.c_str(), std::ios::binary | std::ios::out | std::ios::trunc);
    ASSERT_TRUE(hapFile.is_open());
    hapFile.seekp(0, std::ios_base::beg);
    hapFile.write(miniHapFile, TEST_MINI_HAP_FILE_LENGTH);
    hapFile.close();
    resultCode = HapVerify(rightFile, hapVerifyResult);
    ASSERT_TRUE(resultCode == SIGNATURE_NOT_FOUND);
    /*
     * @tc.steps: step3. create an error hapfile and run HapVerify.
     * @tc.expected: step3. the return will be SIGNATURE_NOT_FOUND.
     */
    std::string rightFile1 = "./signed1.hap";
    std::ofstream hapFile1;
    hapFile1.open(rightFile1.c_str(), std::ios::binary | std::ios::out | std::ios::trunc);
    ASSERT_TRUE(hapFile1.is_open());
    hapFile1.seekp(0, std::ios_base::beg);
    hapFile1.write(miniHapFile, sizeof(miniHapFile));
    hapFile1.seekp(TEST_MINI_HAP_FILE_LENGTH - sizeof(short), std::ios_base::beg);
    hapFile1.close();
    resultCode = HapVerify(rightFile1, hapVerifyResult);
    ASSERT_TRUE(resultCode == SIGNATURE_NOT_FOUND);
    /*
     * @tc.steps: step4. use an empty file to run HapVerify.
     * @tc.expected: step4. the return will be SIGNATURE_NOT_FOUND.
     */
    std::string invalidFile = "./signed2.hap";
    std::ofstream hapFile2;
    hapFile2.open(invalidFile.c_str(), std::ios::binary | std::ios::out | std::ios::trunc);
    ASSERT_TRUE(hapFile2.is_open());
    hapFile2.close();
    resultCode = HapVerify(invalidFile, hapVerifyResult);
    ASSERT_TRUE(resultCode == SIGNATURE_NOT_FOUND);
}

/**
 * @tc.name: HapVerifyTest.HapVerifyOsApp001
 * @tc.desc: The static function will return verify result of signed file;
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, HapVerifyOsApp001, TestSize.Level0)
{
    /*
     * @tc.steps: step1. input a signed file to verify.
     * @tc.expected: step1. the return will be VERIFY_SUCCESS.
     */
    HapByteBuffer hapInnerApp;
    std::string filePath = "./signed_inner.hap";
    ASSERT_TRUE(Base64StringDecode(HAP_FILE_INNER, hapInnerApp));
    std::ofstream hapFile;
    hapFile.open(filePath.c_str(), std::ios::binary | std::ios::out | std::ios::trunc);
    ASSERT_TRUE(hapFile.is_open());
    hapFile.seekp(0, std::ios_base::beg);
    hapFile.write(hapInnerApp.GetBufferPtr(), hapInnerApp.GetCapacity());
    hapFile.close();
    HapVerifyResult hapVerifyResult;
    int32_t ret = HapVerify(filePath, hapVerifyResult);
    ASSERT_EQ(ret, VERIFY_SUCCESS);
}

/**
 * @tc.name: HapVerifyTest.HapVerify002
 * @tc.desc: The static function will return verify result of signed file;
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, HapVerify002, TestSize.Level0)
{
    std::string fileContent[TEST_FILE_NUM] = {HAP_FILE_ECC_SIGN_BASE64, HAP_FILE_RSA_SIGN_BASE64};
    std::string filePath[TEST_FILE_NUM] = {"./signed_ecc.hap", "./signed_rsa.hap"};
    std::string errorfilePath[TEST_FILE_NUM] = {"./signed_ecc_error.hap", "./signed_rsa_error.hap"};
    for (int32_t i = 0; i < TEST_FILE_NUM; i++) {
        /*
         * @tc.steps: step1. input a signed file to verify.
         * @tc.expected: step1. the return will be VERIFY_SUCCESS.
         */
        HapByteBuffer hapFileEccSign;
        ASSERT_TRUE(Base64StringDecode(fileContent[i], hapFileEccSign));
        std::ofstream hapFile;
        hapFile.open(filePath[i].c_str(), std::ios::binary | std::ios::out | std::ios::trunc);
        ASSERT_TRUE(hapFile.is_open());
        hapFile.seekp(0, std::ios_base::beg);
        hapFile.write(hapFileEccSign.GetBufferPtr(), hapFileEccSign.GetCapacity());
        hapFile.close();
        HapVerifyResult hapVerifyResult;
        ASSERT_TRUE(HapVerify(filePath[i], hapVerifyResult) == VERIFY_SUCCESS);
        /*
         * @tc.steps: step2. check verify result.
         * @tc.expected: step2. cert version is 1, certChains Len is 3.
         */
        ProvisionInfo profile = hapVerifyResult.GetProvisionInfo();
        ASSERT_TRUE(profile.type == ProvisionType::RELEASE);
        ASSERT_TRUE(hapVerifyResult.GetVersion() == TEST_SIGN_VERSION);
        std::vector<std::string> publicKeys = hapVerifyResult.GetPublicKey();
        ASSERT_TRUE(static_cast<int>(publicKeys.size()) == TEST_CERT_CHAIN_LEN);
        std::vector<std::string> signatures = hapVerifyResult.GetSignature();
        ASSERT_TRUE(static_cast<int>(signatures.size()) == TEST_CERT_CHAIN_LEN);
        /*
         * @tc.steps: step3. change comment data.
         * @tc.expected: step3. the return will be VERIFY_INTEGRITY_FAIL.
         */
        HapByteBuffer errorCommentFile = hapFileEccSign;
        char tmp = TEST_HAPBYTEBUFFER_CHAR_DATA;
        errorCommentFile.PutByte(0, tmp);
        std::ofstream errorFile;
        errorFile.open(errorfilePath[i].c_str(), std::ios::binary | std::ios::out | std::ios::trunc);
        ASSERT_TRUE(errorFile.is_open());
        errorFile.seekp(0, std::ios_base::beg);
        errorFile.write(errorCommentFile.GetBufferPtr(), errorCommentFile.GetCapacity());
        errorFile.close();
        HapVerifyResult verifyRet;
        ASSERT_TRUE(HapVerify(errorfilePath[i], verifyRet) == VERIFY_INTEGRITY_FAIL);
        /*
         * @tc.steps: step4. change profile pkcs7 data.
         * @tc.expected: step4. the return will be APP_SOURCE_NOT_TRUSTED.
         */
        errorCommentFile.PutByte(TEST_PFOFILE_PKCS7_DATA_INDEX, tmp);
        errorFile.open(errorfilePath[i].c_str(), std::ios::binary | std::ios::out | std::ios::trunc);
        ASSERT_TRUE(errorFile.is_open());
        errorFile.seekp(0, std::ios_base::beg);
        errorFile.write(errorCommentFile.GetBufferPtr(), errorCommentFile.GetCapacity());
        errorFile.close();
        ASSERT_TRUE(HapVerify(errorfilePath[i], verifyRet) == APP_SOURCE_NOT_TRUSTED);
        /*
         * @tc.steps: step5. change app pkcs7 data.
         * @tc.expected: step5. the return will be VERIFY_APP_PKCS7_FAIL.
         */
        errorCommentFile.PutByte(TEST_APP_PKCS7_DATA_INDEX, tmp);
        errorFile.open(errorfilePath[i].c_str(), std::ios::binary | std::ios::out | std::ios::trunc);
        ASSERT_TRUE(errorFile.is_open());
        errorFile.seekp(0, std::ios_base::beg);
        errorFile.write(errorCommentFile.GetBufferPtr(), errorCommentFile.GetCapacity());
        errorFile.close();
        ASSERT_TRUE(HapVerify(errorfilePath[i], verifyRet) == VERIFY_APP_PKCS7_FAIL);
    }
}

/**
 * @tc.name: HapVerifyTest.HapVerify003
 * @tc.desc: The static function will return verify result of signed file;
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, HapVerify003, TestSize.Level0)
{
    std::string fileContent = HAP_FILE_ECC_SIGN_BASE64;
    std::string filePath = "./signed_ecc.hap";
    HapByteBuffer hapFileEccSign;
    ASSERT_TRUE(Base64StringDecode(fileContent, hapFileEccSign));
    std::ofstream hapFile;
    hapFile.open(filePath.c_str(), std::ios::binary | std::ios::out | std::ios::trunc);
    ASSERT_TRUE(hapFile.is_open());
    hapFile.seekp(0, std::ios_base::beg);
    hapFile.write(hapFileEccSign.GetBufferPtr(), hapFileEccSign.GetCapacity());
    hapFile.close();
    HapVerifyResult hapVerifyResult;
    ASSERT_TRUE(ParseHapProfile(filePath, hapVerifyResult) == VERIFY_SUCCESS);

    SignatureInfo hapSignInfo;
    ASSERT_TRUE(ParseHapSignatureInfo(filePath, hapSignInfo) == VERIFY_SUCCESS);
    ProvisionInfo profile = hapVerifyResult.GetProvisionInfo();
    ASSERT_EQ(profile.type, ProvisionType::RELEASE);
    ASSERT_EQ(profile.fingerprint, TEST_FINGERPRINT);
    ASSERT_EQ(profile.versionCode, TEST_VERSION_CODE);
    ASSERT_EQ(profile.versionName, TEST_VERSION_NAME);
    ASSERT_EQ(profile.distributionType, AppDistType::OS_INTEGRATION);
}

/**
 * @tc.name: HapVerifyTest.HapVerify004
 * @tc.desc: The static function will return verify result of signed file;
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, HapVerify004, TestSize.Level1)
{
    std::string filePath = "temp_test_file.hap";
    int32_t filefd = -1;
    std::string bundleName;
    std::string appIdentifier;
    ASSERT_TRUE(ParseBundleNameAndAppIdentifier(filefd, bundleName, appIdentifier) == OPEN_FILE_ERROR);
}

/**
 * @tc.name: HapVerifyTest.HapVerify005
 * @tc.desc: The static function will return verify result of signed file;
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, HapVerify005, TestSize.Level1)
{
    std::string filePath = "temp_test_file.hap";
    std::string bundleName;
    std::string appIdentifier;
    ASSERT_FALSE(ParseBundleNameAndAppIdentifier(1, bundleName, appIdentifier) == VERIFY_SOURCE_INIT_FAIL);
}

/**
 * @tc.name: HapVerifyTest.HapVerify005
 * @tc.desc: The static function will return verify result of signed file;
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, HapVerify006, TestSize.Level1)
{
    std::string filePath = "/data/update/ticket/verify_test.p7b";
    int fd = open(filePath.c_str(), O_RDONLY);
    std::string bundleName;
    std::string appIdentifier;
    EXPECT_FALSE(ParseBundleNameAndAppIdentifier(fd, bundleName, appIdentifier) == VERIFY_SOURCE_INIT_FAIL);
    close(fd);
}

/**
 * @tc.name: HapVerifyTest.StringHash001
 * @tc.desc: The static function will return hash string;
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, StringHash001, TestSize.Level1)
{
    std::string message1 = "1315398076000C152942D948D3EB835324C80534674129456FF6F951105E0E711B1A356E39269";
    std::string message2 = message1;
    std::string message3 = "1303837768000C152942D948D3EB835324C80534674129456FF6F951105E0E711B1A356E39269";

    std::string uuid1 = GenerateUuidByKey(message1);
    EXPECT_EQ(uuid1.size(), 36);
    std::string uuid2 = GenerateUuidByKey(message2);
    EXPECT_EQ(uuid2.size(), 36);
    std::string uuid3 = GenerateUuidByKey(message3);
    EXPECT_EQ(uuid3.size(), 36);

    EXPECT_EQ(uuid1, uuid2);
    EXPECT_NE(uuid1, uuid3);
}

/**
 * @tc.name: HapVerifyTest.VerifyProfile001
 * @tc.desc: The static function will return verify result of p7b file;
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, VerifyProfile001, TestSize.Level1)
{
    ProvisionInfo provisionInfo;
    int32_t ret = VerifyProfile("/data/test.p7b", provisionInfo);
    EXPECT_NE(ret, VERIFY_SUCCESS);
    ret = VerifyProfile("/data/update/ticket/verify_test.p7b", provisionInfo);
    EXPECT_EQ(ret, VERIFY_SUCCESS);
    ret = VerifyProfile("/data/update/ticket/verify_err.p7b", provisionInfo);
    EXPECT_NE(ret, VERIFY_SUCCESS);
}

/**
 * @tc.name: HapVerifyTest.VerifyProfileByP7bBlock002
 * @tc.desc: The static function will return verify result of p7b file;
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, VerifyProfileByP7bBlock002, TestSize.Level1)
{
    ProvisionInfo provisionInfo;
    int32_t ret = VerifyProfileByP7bBlock(0, nullptr, false, provisionInfo);
    EXPECT_EQ(ret, PROFILE_PARSE_FAIL);
}

/**
 * @tc.name: HapVerifyTest.VerifyProfileByP7bBlock003
 * @tc.desc: The static function will return verify result of p7b file;
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, VerifyProfileByP7bBlock003, TestSize.Level1)
{
    int32_t fd = open("/data/update/ticket/verify_test.p7b", O_RDONLY);
    struct stat st;
    fstat(fd, &st);
    std::vector<unsigned char> buffer(st.st_size);
    ssize_t readSize = pread(fd, buffer.data(), st.st_size, 0);
    EXPECT_EQ(readSize, buffer.size());
    close(fd);
    const unsigned char* p7bData = buffer.data();
    uint32_t p7bLen = static_cast<uint32_t>(buffer.size());
    ProvisionInfo provisionInfo;
    int32_t ret = VerifyProfileByP7bBlock(p7bLen, p7bData, false, provisionInfo);
    EXPECT_EQ(ret, VERIFY_SUCCESS);
    EXPECT_TRUE(provisionInfo.bundleInfo.bundleName.empty());
}

/**
 * @tc.name: HapVerifyTest.VerifyProfileByP7bBlock004
 * @tc.desc: The static function will return verify result of p7b file;
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, VerifyProfileByP7bBlock004, TestSize.Level1)
{
    int32_t fd = open("/data/update/ticket/verify_test.p7b", O_RDONLY);
    struct stat st;
    fstat(fd, &st);
    std::vector<unsigned char> buffer(st.st_size);
    ssize_t readSize = pread(fd, buffer.data(), st.st_size, 0);
    EXPECT_EQ(readSize, buffer.size());
    close(fd);
    const unsigned char* p7bData = buffer.data();
    uint32_t p7bLen = static_cast<uint32_t>(buffer.size());
    ProvisionInfo provisionInfo;
    int32_t ret = VerifyProfileByP7bBlock(p7bLen, p7bData, true, provisionInfo);
    EXPECT_EQ(ret, VERIFY_SUCCESS);
    EXPECT_FALSE(provisionInfo.bundleInfo.bundleName.empty());
}

/**
 * @tc.name: HapVerifyTest.AppDistTypeToString001
 * @tc.desc: The static function will return string of appDistType;
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, AppDistTypeToString001, TestSize.Level1)
{
    ProvisionInfo provisionInfo;
    std::string ret = AppDistTypeToString(AppDistType::APP_GALLERY);
    EXPECT_EQ(ret, "app_gallery");
    AppDistType type = ParseAppDistType(ret);
    EXPECT_EQ(type, AppDistType::APP_GALLERY);
    ret = AppDistTypeToString(AppDistType::NONE_TYPE);
    EXPECT_TRUE(ret.empty());
}

/**
 * @tc.name: HapVerifyTest.ParseProvisionJson001
 * @tc.desc: ParseProvisionJson returns VERIFY_SUCCESS and fills appId, fingerprint and organization.
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, ParseProvisionJson001, TestSize.Level1)
{
    ProvisionInfo provisionInfo;
    int32_t ret = ParseProvisionJson(TEST_VALID_PROVISION_JSON, provisionInfo);
    EXPECT_EQ(ret, VERIFY_SUCCESS);
    EXPECT_FALSE(provisionInfo.appId.empty());
    EXPECT_FALSE(provisionInfo.fingerprint.empty());
    EXPECT_EQ(provisionInfo.organization, "TestOrg");
}

/**
 * @tc.name: HapVerifyTest.ParseProvisionJson002
 * @tc.desc: ParseProvisionJson returns PROFILE_PARSE_FAIL for invalid JSON, invalid cert or empty cert.
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, ParseProvisionJson002, TestSize.Level1)
{
    ProvisionInfo provisionInfo;
    EXPECT_EQ(ParseProvisionJson("not a json string", provisionInfo), PROFILE_PARSE_FAIL);
    EXPECT_TRUE(provisionInfo.appId.empty());

    EXPECT_EQ(ParseProvisionJson(TEST_INVALID_CERT_PROVISION_JSON, provisionInfo), PROFILE_PARSE_FAIL);
    EXPECT_TRUE(provisionInfo.appId.empty());

    EXPECT_EQ(ParseProvisionJson(TEST_EMPTY_CERT_PROVISION_JSON, provisionInfo), PROFILE_PARSE_FAIL);
    EXPECT_TRUE(provisionInfo.appId.empty());
}

/**
 * @tc.name: HapVerifyTest.GetHapSignTime001
 * @tc.desc: GetHapSignTime returns FILE_PATH_INVALID for an invalid path.
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, GetHapSignTime001, TestSize.Level1)
{
    int64_t signTime = 0;
    int32_t ret = GetHapSignTime("./not_exist_path.hap", signTime);
    EXPECT_EQ(ret, FILE_PATH_INVALID);
    EXPECT_EQ(signTime, 0);
}

/**
 * @tc.name: HapVerifyTest.GetHapSignTime002
 * @tc.desc: GetHapSignTime returns SIGNATURE_NOT_FOUND for an unsigned hap.
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, GetHapSignTime002, TestSize.Level1)
{
    std::string filePath = "./unsigned_sign_time.hap";
    std::ofstream hapFile;
    hapFile.open(filePath.c_str(), std::ios::binary | std::ios::out | std::ios::trunc);
    ASSERT_TRUE(hapFile.is_open());
    hapFile.seekp(0, std::ios_base::beg);
    hapFile.write(miniHapFile, TEST_MINI_HAP_FILE_LENGTH);
    hapFile.close();
    int64_t signTime = 0;
    int32_t ret = GetHapSignTime(filePath, signTime);
    EXPECT_EQ(ret, SIGNATURE_NOT_FOUND);
    EXPECT_EQ(signTime, 0);
}

/**
 * @tc.name: HapVerifyTest.GetHapSignTime003
 * @tc.desc: GetHapSignTime returns VERIFY_SUCCESS and a positive sign time for a signed hap.
 * @tc.type: FUNC
 */
HWTEST_F(HapVerifyTest, GetHapSignTime003, TestSize.Level1)
{
    HapByteBuffer hapEccSign;
    ASSERT_TRUE(Base64StringDecode(HAP_FILE_ECC_SIGN_BASE64, hapEccSign));
    std::string filePath = "./signed_sign_time.hap";
    std::ofstream hapFile;
    hapFile.open(filePath.c_str(), std::ios::binary | std::ios::out | std::ios::trunc);
    ASSERT_TRUE(hapFile.is_open());
    hapFile.seekp(0, std::ios_base::beg);
    hapFile.write(hapEccSign.GetBufferPtr(), hapEccSign.GetCapacity());
    hapFile.close();
    int64_t signTime = 0;
    int32_t ret = GetHapSignTime(filePath, signTime);
    EXPECT_EQ(ret, VERIFY_SUCCESS);
    EXPECT_GT(signTime, 0);
}
}
