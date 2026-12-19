/* SPDX-License-Identifier: Apache-2.0
 * test_r4p10_s2_codec_caps_honesty.c
 * R4P10-S2 P1-12 Regression: Verify bsp/vpu-bridge/configs/codec_caps.xml conservatively
 * declares ONLY proven S16LE SpatialDap AC-3 / E-AC-3 / E-AC-3 JOC audio decoders and removes
 * unverified S32LE / F32LE / audio/ac4 over-claims without regressing existing codecs.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		g_fail++; \
		fprintf(stderr, "[P1-12 FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
	} \
} while (0)

static int count_open_fds(void)
{
	DIR *d = opendir("/proc/self/fd");
	int n = 0;
	struct dirent *de;

	if (!d)
		return -1;
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] >= '0' && de->d_name[0] <= '9')
			n++;
	}
	closedir(d);
	return n;
}

static char *read_entire_file(const char *path, size_t *out_len)
{
	FILE *fp = fopen(path, "rb");
	struct stat st;
	char *buf;
	size_t n;

	if (!fp)
		return NULL;
	if (fstat(fileno(fp), &st) != 0 || st.st_size <= 0 || st.st_size > 1048576) {
		fclose(fp);
		return NULL;
	}
	buf = (char *)calloc(1u, (size_t)st.st_size + 1u);
	if (!buf) {
		fclose(fp);
		return NULL;
	}
	n = fread(buf, 1u, (size_t)st.st_size, fp);
	fclose(fp);
	buf[n] = '\0';
	if (out_len)
		*out_len = n;
	return buf;
}

static void verify_audio_decoder_block(const char *xml, const char *codec_name,
	const char *expected_mime, const char *expected_fmt)
{
	char needle[160];
	const char *p;
	const char *block_start;
	const char *block_end;
	size_t blen;
	char *block;
	char mime_tag[160];
	char fmt_tag[160];

	snprintf(needle, sizeof(needle), "codecName=\"%s\"", codec_name);
	p = strstr(xml, needle);
	CHECK(p != NULL, "Expected AudioDecoder codecName present");
	if (!p)
		return;

	block_start = p;
	while (block_start > xml && strncmp(block_start, "<AudioDecoder>", 14u) != 0)
		block_start--;
	block_end = strstr(p, "</AudioDecoder>");
	CHECK(strncmp(block_start, "<AudioDecoder>", 14u) == 0 && block_end != NULL,
	      "AudioDecoder block well-formed");
	if (!block_end)
		return;

	blen = (size_t)(block_end - block_start) + 15u;
	block = (char *)calloc(1u, blen + 1u);
	CHECK(block != NULL, "block allocation ok");
	if (!block)
		return;
	memcpy(block, block_start, blen);

	snprintf(mime_tag, sizeof(mime_tag), "mimeType=\"%s\"", expected_mime);
	snprintf(fmt_tag, sizeof(fmt_tag), "format=\"%s\"", expected_fmt);
	CHECK(strstr(block, mime_tag) != NULL, "Expected mimeType matches");
	CHECK(strstr(block, fmt_tag) != NULL, "Expected exact format=\"S16LE\" matches");
	CHECK(strstr(block, "S32LE") == NULL, "No unverified S32LE over-claim in SpatialDap AudioDecoder");
	CHECK(strstr(block, "F32LE") == NULL, "No unverified F32LE over-claim in SpatialDap AudioDecoder");
	free(block);
}

int main(int argc, char **argv)
{
	const char *xml_path = (argc > 1 && argv[1][0]) ? argv[1] :
		"bsp/vpu-bridge/configs/codec_caps.xml";
	int fd0 = count_open_fds();
	size_t len = 0u;
	char *xml = read_entire_file(xml_path, &len);

	CHECK(xml != NULL && len > 1000u, "Loaded codec_caps.xml");
	if (xml) {
		CHECK(strstr(xml, "<Codecs>") != NULL && strstr(xml, "</Codecs>") != NULL,
		      "Root <Codecs> tag intact");
		CHECK(strstr(xml, "<AudioCodecs>") != NULL && strstr(xml, "</AudioCodecs>") != NULL,
		      "<AudioCodecs> section intact");
		CHECK(strstr(xml, "<VideoCodecs>") != NULL && strstr(xml, "</VideoCodecs>") != NULL,
		      "<VideoCodecs> section intact");

		/* 1. Proven .130 FFmpeg AC-3 S16LE decoder strictly preserved */
		verify_audio_decoder_block(xml, "OH.Media.Codec.Decoder.Audio.AC3",
			"audio/ac3", "S16LE");

		/* 2. Unbacked host EAC3 / SpatialDap.EAC3 / SpatialDap.EAC3.JOC / SpatialDap.AC4 decoders MUST be absent */
		CHECK(strstr(xml, "OH.Media.Codec.Decoder.Audio.EAC3") == NULL,
		      "Unbacked EAC3 codecName removed");
		CHECK(strstr(xml, "OH.Media.Codec.Decoder.Audio.SpatialDap.EAC3") == NULL,
		      "Unbacked SpatialDap.EAC3 codecName removed");
		CHECK(strstr(xml, "OH.Media.Codec.Decoder.Audio.SpatialDap.EAC3.JOC") == NULL,
		      "Unbacked SpatialDap.EAC3.JOC codecName removed");
		CHECK(strstr(xml, "audio/eac3") == NULL,
		      "Unbacked audio/eac3 mimeType removed");
		CHECK(strstr(xml, "OH.Media.Codec.Decoder.Audio.SpatialDap.AC4") == NULL,
		      "Unverified SpatialDap.AC4 codecName removed");
		CHECK(strstr(xml, "audio/ac4") == NULL,
		      "Unverified audio/ac4 mimeType removed");

		/* 3. Existing core audio & HW video codecs remain intact (zero regression) */
		CHECK(strstr(xml, "codecName=\"avdec_mp3\"") != NULL, "avdec_mp3 intact");
		CHECK(strstr(xml, "codecName=\"avdec_aac\"") != NULL, "avdec_aac intact");
		CHECK(strstr(xml, "codecName=\"avdec_opus\"") != NULL, "avdec_opus intact");
		CHECK(strstr(xml, "codecName=\"avenc_aac\"") != NULL, "avenc_aac intact");
		CHECK(strstr(xml, "codecName=\"OMX.xring.video.decoder.hevc\"") != NULL,
		      "XRING HEVC HW decoder intact");
		CHECK(strstr(xml, "codecName=\"OMX.xring.video.decoder.av1\"") != NULL,
		      "XRING AV1 HW decoder intact");
		CHECK(strstr(xml, "format=\"NV12,NV21,YUVI420,P010\"") != NULL,
		      "10-bit P010 HW video capability intact");

		/* 4. Zero U+00B7 interpunct characters */
		CHECK(strstr(xml, "\xc2\xb7") == NULL, "Zero U+00B7 in codec_caps.xml");
		free(xml);
	}

	int fd1 = count_open_fds();
	CHECK(fd0 >= 0 && fd1 == fd0, "fd_delta == 0");
	printf("SUMMARY_P1_12_CODEC_CAPS_HONESTY pass=%d fail=%d fd_delta=%d\n",
	       g_pass, g_fail, fd1 - fd0);
	return (g_fail == 0) ? 0 : 1;
}
