/*
 * Minimal ABI-safe C wrapper around system libvpx (VP8 real-time encoder/decoder)
 * for Aizu's pure-Rust Signal 1:1 video call engine.
 *
 * Compiled against the exact system libvpx headers via build.rs + cc so struct
 * layouts, ABI version macros, and variadic vpx_codec_control calls are guaranteed
 * to match across libvpx releases and CPU architectures.
 */

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <vpx/vp8cx.h>
#include <vpx/vp8dx.h>
#include <vpx/vpx_decoder.h>
#include <vpx/vpx_encoder.h>
#include <vpx/vpx_image.h>

typedef struct {
    vpx_codec_ctx_t codec;
    vpx_codec_enc_cfg_t cfg;
    vpx_image_t img;
    uint32_t width;
    uint32_t height;
    uint32_t fps;
} AizuVp8Encoder;

typedef struct {
    vpx_codec_ctx_t codec;
} AizuVp8Decoder;

typedef void (*AizuVp8FrameCb)(
    void *userdata,
    const uint8_t *y, int y_stride,
    const uint8_t *u, int u_stride,
    const uint8_t *v, int v_stride,
    uint32_t width, uint32_t height);

AizuVp8Encoder *aizu_vp8_enc_new(uint32_t width, uint32_t height, uint32_t fps, uint32_t bitrate_kbps) {
    if (width < 16 || height < 16 || (width & 1) || (height & 1)) {
        return NULL;
    }
    if (fps == 0) {
        fps = 15;
    }
    if (bitrate_kbps < 80) {
        bitrate_kbps = 80;
    }

    AizuVp8Encoder *enc = (AizuVp8Encoder *)calloc(1, sizeof(AizuVp8Encoder));
    if (!enc) {
        return NULL;
    }
    enc->width = width;
    enc->height = height;
    enc->fps = fps;

    vpx_codec_iface_t *iface = vpx_codec_vp8_cx();
    if (vpx_codec_enc_config_default(iface, &enc->cfg, 0) != VPX_CODEC_OK) {
        free(enc);
        return NULL;
    }

    enc->cfg.g_w = width;
    enc->cfg.g_h = height;
    enc->cfg.g_timebase.num = 1;
    enc->cfg.g_timebase.den = fps;
    enc->cfg.g_threads = 2;
    enc->cfg.g_pass = VPX_RC_ONE_PASS;
    enc->cfg.g_lag_in_frames = 0;
    enc->cfg.rc_end_usage = VPX_CBR;
    enc->cfg.rc_target_bitrate = bitrate_kbps;
    enc->cfg.rc_min_quantizer = 8;
    enc->cfg.rc_max_quantizer = 54;
    enc->cfg.rc_undershoot_pct = 95;
    enc->cfg.rc_overshoot_pct = 100;
    enc->cfg.rc_buf_sz = 1000;
    enc->cfg.rc_buf_initial_sz = 600;
    enc->cfg.rc_buf_optimal_sz = 600;
    enc->cfg.kf_mode = VPX_KF_AUTO;
    enc->cfg.kf_min_dist = 0;
    enc->cfg.kf_max_dist = fps * 5;
    enc->cfg.g_error_resilient = VPX_ERROR_RESILIENT_DEFAULT | VPX_ERROR_RESILIENT_PARTITIONS;

    if (vpx_codec_enc_init(&enc->codec, iface, &enc->cfg, 0) != VPX_CODEC_OK) {
        free(enc);
        return NULL;
    }

    /* Fast real-time tuning matching WebRTC VP8 defaults. */
    vpx_codec_control(&enc->codec, VP8E_SET_CPUUSED, 6);
    vpx_codec_control(&enc->codec, VP8E_SET_STATIC_THRESHOLD, 1);
    vpx_codec_control(&enc->codec, VP8E_SET_NOISE_SENSITIVITY, 1);
    vpx_codec_control(&enc->codec, VP8E_SET_TOKEN_PARTITIONS, VP8_ONE_TOKENPARTITION);

    if (!vpx_img_alloc(&enc->img, VPX_IMG_FMT_I420, width, height, 16)) {
        vpx_codec_destroy(&enc->codec);
        free(enc);
        return NULL;
    }

    return enc;
}

int aizu_vp8_enc_set_bitrate(AizuVp8Encoder *enc, uint32_t bitrate_kbps) {
    if (!enc) {
        return -1;
    }
    if (bitrate_kbps < 80) {
        bitrate_kbps = 80;
    }
    if (bitrate_kbps > 2500) {
        bitrate_kbps = 2500;
    }
    if (enc->cfg.rc_target_bitrate == bitrate_kbps) {
        return 0;
    }
    enc->cfg.rc_target_bitrate = bitrate_kbps;
    return vpx_codec_enc_config_set(&enc->codec, &enc->cfg) == VPX_CODEC_OK ? 0 : -1;
}

int aizu_vp8_enc_encode(
    AizuVp8Encoder *enc,
    const uint8_t *y,
    const uint8_t *u,
    const uint8_t *v,
    int64_t pts,
    int force_keyframe,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len,
    int *out_is_keyframe)
{
    if (!enc || !y || !u || !v || !out_buf || !out_len || !out_is_keyframe) {
        return -1;
    }

    const uint32_t w = enc->width;
    const uint32_t h = enc->height;
    const uint32_t cw = w / 2;
    const uint32_t ch = h / 2;

    for (uint32_t row = 0; row < h; ++row) {
        memcpy(enc->img.planes[VPX_PLANE_Y] + row * enc->img.stride[VPX_PLANE_Y], y + row * w, w);
    }
    for (uint32_t row = 0; row < ch; ++row) {
        memcpy(enc->img.planes[VPX_PLANE_U] + row * enc->img.stride[VPX_PLANE_U], u + row * cw, cw);
        memcpy(enc->img.planes[VPX_PLANE_V] + row * enc->img.stride[VPX_PLANE_V], v + row * cw, cw);
    }

    vpx_enc_frame_flags_t flags = force_keyframe ? VPX_EFLAG_FORCE_KF : 0;
    if (vpx_codec_encode(&enc->codec, &enc->img, pts, 1, flags, VPX_DL_REALTIME) != VPX_CODEC_OK) {
        return -2;
    }

    *out_len = 0;
    *out_is_keyframe = 0;

    vpx_codec_iter_t iter = NULL;
    const vpx_codec_cx_pkt_t *pkt = NULL;
    while ((pkt = vpx_codec_get_cx_data(&enc->codec, &iter)) != NULL) {
        if (pkt->kind == VPX_CODEC_CX_FRAME_PKT) {
            if (*out_len + pkt->data.frame.sz > out_cap) {
                return -3;
            }
            memcpy(out_buf + *out_len, pkt->data.frame.buf, pkt->data.frame.sz);
            *out_len += pkt->data.frame.sz;
            if (pkt->data.frame.flags & VPX_FRAME_IS_KEY) {
                *out_is_keyframe = 1;
            }
        }
    }

    return 0;
}

void aizu_vp8_enc_free(AizuVp8Encoder *enc) {
    if (!enc) {
        return;
    }
    vpx_img_free(&enc->img);
    vpx_codec_destroy(&enc->codec);
    free(enc);
}

AizuVp8Decoder *aizu_vp8_dec_new(void) {
    AizuVp8Decoder *dec = (AizuVp8Decoder *)calloc(1, sizeof(AizuVp8Decoder));
    if (!dec) {
        return NULL;
    }
    vpx_codec_dec_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.threads = 2;

    if (vpx_codec_dec_init(&dec->codec, vpx_codec_vp8_dx(), &cfg, 0) != VPX_CODEC_OK) {
        free(dec);
        return NULL;
    }
    return dec;
}

int aizu_vp8_dec_decode(
    AizuVp8Decoder *dec,
    const uint8_t *data,
    size_t len,
    AizuVp8FrameCb cb,
    void *userdata)
{
    if (!dec || !data || len == 0 || len > UINT_MAX || !cb) {
        return -1;
    }
    if (vpx_codec_decode(&dec->codec, data, (unsigned int)len, NULL, 0) != VPX_CODEC_OK) {
        return -2;
    }

    int decoded = 0;
    vpx_codec_iter_t iter = NULL;
    vpx_image_t *img = NULL;
    while ((img = vpx_codec_get_frame(&dec->codec, &iter)) != NULL) {
        if (img->fmt == VPX_IMG_FMT_I420 && img->d_w > 0 && img->d_h > 0) {
            cb(
                userdata,
                img->planes[VPX_PLANE_Y], img->stride[VPX_PLANE_Y],
                img->planes[VPX_PLANE_U], img->stride[VPX_PLANE_U],
                img->planes[VPX_PLANE_V], img->stride[VPX_PLANE_V],
                img->d_w, img->d_h);
            decoded++;
        }
    }
    return decoded;
}

void aizu_vp8_dec_free(AizuVp8Decoder *dec) {
    if (!dec) {
        return;
    }
    vpx_codec_destroy(&dec->codec);
    free(dec);
}
