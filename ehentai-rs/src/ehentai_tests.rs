// --- ehentai-rs 单元测试 ---

#[cfg(test)]
mod tests {
    use crate::*;

    #[test]
    fn test_ehentai_hato_bilingual_match() {
        let raw = "[鳩DEVIL部 (鳩鳩JOJO)] 師匠!覗くのやめて 早く助けてください! (ゼンレスゾーンゼロ) [中国翻訳] [DL版]";
        let context = preprocess_title(raw);
        let expected_lang = detect_title_expected_lang(raw);
        assert_eq!(context.group, "鳩DEVIL部");
        assert_eq!(context.artist, "鳩鳩JOJO");
        assert!(context.has_real_work);
        assert_eq!(expected_lang, ExpectedLang::Chinese);

        let settings = Settings {
            smart_lang_match: true,
            ..Default::default()
        };
        let cand = EhGalleryCandidate {
            gid: "4128712".to_string(),
            title: "[HatoDEVILbu (Hato Hato Jojo)] Shishou! Nozoku no Yamete Hayaku Tasuketekudasai! | 师父!不要再旁观了 请快点过来救一下呀! (Zenless Zone Zero) [Chinese] [欶澜汉化组] [Digital]".to_string(),
            title_jpn: "[鳩DEVIL部 (鳩鳩JOJO)] 師匠!覗くのやめて 早く助けてください! (ゼンレスゾーンゼロ) [中国翻訳] [DL版]".to_string(),
            tags: vec![
                "group:hatodevilbu".to_string(),
                "artist:hato hato jojo".to_string(),
                "parody:zenless zone zero".to_string(),
                "language:chinese".to_string(),
                "language:translated".to_string(),
            ],
            ..Default::default()
        };
        let score = score_eh_candidate(&cand, &context, raw, expected_lang, &settings);
        let confident = eh_candidates_have_confident_match(&[cand], &context, raw, expected_lang, &settings);
        assert!(score >= 10000);
        assert!(confident, "Should be confident match");
    }

    #[test]
    fn test_ehentai_expunged_and_textless_ranking() {
        let raw_title = "[白魚京] 「皆の手」～スズラン～ (アークナイツ) [Textless]";
        let context = preprocess_title(raw_title);
        let expected_lang = detect_title_expected_lang(raw_title);
        assert_eq!(expected_lang, ExpectedLang::Japanese);

        let settings = Settings {
            smart_lang_match: true,
            ..Default::default()
        };

        // Candidate 0: 3621880 (Japanese normal DL, expunged)
        let mut cand0 = EhGalleryCandidate {
            gid: "3621880".to_string(),
            token: "000".to_string(),
            title: "[Shirokujichu (Shirauokei)] Mina no Te (Arknights) [Digital]".to_string(),
            title_jpn: "[白九時中 (白魚京)] 皆の手 (アークナイツ) [DL版]".to_string(),
            tags: vec!["group:shirokujichu".to_string(), "artist:shirauokei".to_string(), "parody:arknights".to_string(), "language:japanese".to_string()],
            posted: "2025-11-05 17:40:45".to_string(),
            expunged: true,
            ..Default::default()
        };

        // Candidate 1: 3621881 (Textless Japanese DL, expunged, tagged speechless or other)
        let mut cand1 = EhGalleryCandidate {
            gid: "3621881".to_string(),
            token: "111".to_string(),
            title: "[Shirokujichu (Shirauokei)] Mina no Te (Arknights) [Textless] [Digital]".to_string(),
            title_jpn: "[白九時中 (白魚京)] 皆の手 (アークナイツ) [無字] [DL版]".to_string(),
            tags: vec!["group:shirokujichu".to_string(), "artist:shirauokei".to_string(), "parody:arknights".to_string(), "language:speechless".to_string(), "language:other".to_string()],
            posted: "2025-11-05 17:41:17".to_string(),
            expunged: true,
            ..Default::default()
        };

        // Candidate 2: 3684831 (Chinese translation DL, normal online gallery)
        let mut cand2 = EhGalleryCandidate {
            gid: "3684831".to_string(),
            token: "222".to_string(),
            title: "[Shirokujichu (Shirauokei)] Mina no Te (Arknights) [Chinese] [堕樱汉化组] [Digital]".to_string(),
            title_jpn: "[白九時中 (白魚京)] 皆の手 (アークナイツ) [中国翻訳] [DL版]".to_string(),
            tags: vec!["group:shirokujichu".to_string(), "artist:shirauokei".to_string(), "parody:arknights".to_string(), "language:chinese".to_string(), "language:translated".to_string()],
            posted: "2025-12-14 08:48:41".to_string(),
            expunged: false,
            ..Default::default()
        };

        // Candidate AI: 3477147 (Chinese AI translation with text, full subtitle)
        let mut cand_ai = EhGalleryCandidate {
            gid: "3477147".to_string(),
            token: "ai".to_string(),
            title: "[Shirokujichu (Shirauokei)] Mina no Te -Suzuran- (Arknights) [Chinese] [XueHuKING个人ai汉化自嵌]".to_string(),
            title_jpn: "[白魚京] 「皆の手」～スズラン～ (アークナイツ) [中国翻訳]".to_string(),
            tags: vec!["group:shirokujichu".to_string(), "artist:shirauokei".to_string(), "parody:arknights".to_string(), "language:chinese".to_string(), "language:translated".to_string()],
            posted: "2025-08-09 16:22:34".to_string(),
            expunged: false,
            ..Default::default()
        };

        cand0.score = score_eh_candidate(&cand0, &context, raw_title, expected_lang, &settings);
        cand1.score = score_eh_candidate(&cand1, &context, raw_title, expected_lang, &settings);
        cand2.score = score_eh_candidate(&cand2, &context, raw_title, expected_lang, &settings);
        cand_ai.score = score_eh_candidate(&cand_ai, &context, raw_title, expected_lang, &settings);

        assert_eq!(cand1.score - cand0.score, 1000, "Textless bonus must be +1000 without duplicate extra_tokens inflation");
        assert!(cand0.score > cand2.score + 2000, "Raw DL must outscore Chinese translation when Japanese expected");

        assert!(!eh_candidates_have_confident_match(&[cand2.clone()], &context, raw_title, expected_lang, &settings), "Chinese candidate must NOT be confident match when user expects Textless raw");
        assert!(!eh_candidates_have_confident_match(&[cand0.clone()], &context, raw_title, expected_lang, &settings), "Normal raw candidate must NOT be confident match when user expects Textless");
        assert!(!eh_candidates_have_confident_match(&[cand_ai.clone()], &context, raw_title, expected_lang, &settings), "Chinese AI candidate must NOT be confident match when user expects Textless raw");
        assert!(eh_candidates_have_confident_match(&[cand1.clone()], &context, raw_title, expected_lang, &settings), "Textless candidate MUST be confident match");

        let mut list_same_title = vec![cand0.clone(), cand1.clone(), cand2.clone()];
        for cand in list_same_title.iter_mut() {
            let sim_score = calculate_candidate_levenshtein_score(
                &context,
                &cand.title,
                &cand.title_jpn,
            );
            cand.score += sim_score;
        }
        list_same_title.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| b.gid.cmp(&a.gid)));
        assert_eq!(list_same_title[0].gid, "3621881", "Textless candidate (3621881) must rank #1 among canonical title works");
        assert_eq!(list_same_title[1].gid, "3621880", "Raw DL (3621880) must rank #2");
        assert_eq!(list_same_title[2].gid, "3684831", "Chinese DL (3684831) must rank #3");

        let clean_raw = "[白魚京] 皆の手 (アークナイツ) [Textless]";
        let clean_ctx = preprocess_title(clean_raw);
        let mut c_cand1 = cand1.clone();
        let mut c_cand_ai = cand_ai.clone();
        c_cand1.score = score_eh_candidate(&c_cand1, &clean_ctx, clean_raw, expected_lang, &settings)
            + calculate_candidate_levenshtein_score(&clean_ctx, &c_cand1.title, &c_cand1.title_jpn);
        c_cand_ai.score = score_eh_candidate(&c_cand_ai, &clean_ctx, clean_raw, expected_lang, &settings)
            + calculate_candidate_levenshtein_score(&clean_ctx, &c_cand_ai.title, &c_cand_ai.title_jpn);
        assert!(c_cand1.score > c_cand_ai.score + 5000, "Textless must dominate Chinese AI translation when search title matches canonical work");
    }

    #[test]
    fn test_ehentai_same_author_unrelated_filtering_plan_a() {
        let raw_title = "[ニャリャポンガ (世界最速のパンダ)] 呼延灼ちゃんとHなをつくる話 (Fate／Grand Order) [中国翻訳] [DL版] [千禧美少女汉化]";
        let context = preprocess_title(raw_title);
        assert_eq!(context.has_real_work, true);
        assert_eq!(context.artist, "世界最速のパンダ");
        assert_eq!(context.group, "ニャリャポンガ");

        let expected_lang = detect_title_expected_lang(raw_title);
        let settings = Settings {
            smart_lang_match: true,
            ..Default::default()
        };

        // Candidate 1: 正确画廊 (带“同人誌”)
        let mut cand1 = EhGalleryCandidate {
            gid: "3237741".to_string(),
            token: "aaa".to_string(),
            title: "[Nyala Ponga (Sekai Saisoku no Panda)] Huyan Zhuo-chan to H na Doujinshi o Tsukuru Hanashi (Fate/Grand Order) [Chinese] [Digital]".to_string(),
            title_jpn: "[ニャリャポンガ (世界最速のパンダ)] 呼延灼ちゃんとHな同人誌をつくる話 (Fate/Grand Order) [中国翻訳] [DL版]".to_string(),
            tags: vec!["artist:sekai saisoku no panda".to_string(), "group:nyala ponga".to_string(), "language:chinese".to_string()],
            posted: "2025-02-14 07:28:21".to_string(),
            ..Default::default()
        };

        // Candidate 2: 同作者无关漫画（大凤），应剔除 (score <= -90000)
        let mut cand2 = EhGalleryCandidate {
            gid: "1911867".to_string(),
            token: "bbb".to_string(),
            title: "[Sekai Saisoku no Panda] Learning about the Female Genitalia with Taiho (Kantai Collection) [Chinese]".to_string(),
            title_jpn: "[世界最速のパンダ] 大鳳ちゃんで学ぶ女性生殖器 (艦隊これくしょん -艦これ-) [中国翻訳]".to_string(),
            tags: vec!["artist:sekai saisoku no panda".to_string(), "language:chinese".to_string()],
            posted: "2021-05-16 12:56:45".to_string(),
            ..Default::default()
        };

        // Candidate 3: 同作者无关漫画（爱里寿），应剔除
        let mut cand3 = EhGalleryCandidate {
            gid: "3054745".to_string(),
            token: "ccc".to_string(),
            title: "[Nyala Ponga (Sekai Saisoku no Panda)] Shimada Arisu-chan de Manabu Onnanoko no Jintai [English]".to_string(),
            title_jpn: "[ニャリャポンガ (世界最速のパンダ)] 島田愛里寿ちゃんで学ぶ女の子の人体〈骨盤編〉上 [英訳]".to_string(),
            tags: vec!["artist:sekai saisoku no panda".to_string(), "group:nyala ponga".to_string(), "language:english".to_string()],
            posted: "2024-09-11 14:02:39".to_string(),
            ..Default::default()
        };

        cand1.score = score_eh_candidate(&cand1, &context, raw_title, expected_lang, &settings);
        cand2.score = score_eh_candidate(&cand2, &context, raw_title, expected_lang, &settings);
        cand3.score = score_eh_candidate(&cand3, &context, raw_title, expected_lang, &settings);

        assert!(cand1.score >= 8800, "Correct gallery base score should be >= 8800 (confident threshold is 7000)");
        assert!(eh_candidates_have_confident_match(&[cand1.clone()], &context, raw_title, expected_lang, &settings));
        assert!(cand2.score <= -90000, "Candidate 2 (Taiho) must be rejected (<= -90000)");
        assert!(cand3.score <= -90000, "Candidate 3 (Arisu) must be rejected (<= -90000)");

        let mut list = vec![cand1, cand2, cand3];
        list.sort_by(|a, b| b.score.cmp(&a.score));
        assert_eq!(list[0].gid, "3237741", "Target gallery must rank #1");
        assert!(list[1].score < list[0].score, "Other works rank below target");
    }

    #[test]
    fn test_ehentai_sample_ranking() {
        let raw_title = "[つくてん (円つくも)] [FANBOX] 2023-03-19 シュエリンとえっち (ブルーアーカイブ)";
        let context = preprocess_title(raw_title);
        let expected_lang = detect_title_expected_lang(raw_title);
        let settings = Settings::default();

        // 1. Target gallery: 目标本子完整版
        let cand_target = EhGalleryCandidate {
            gid: "2498122".to_string(),
            token: "target".to_string(),
            title: "[Madoka Tsukumo] Shuerin to Ecchi (Blue Archive)".to_string(),
            title_jpn: "[円つくも] シュエリンとえっち (ブルーアーカイブ)".to_string(),
            tags: vec!["artist:madoka tsukumo".to_string(), "parody:blue archive".to_string()],
            posted: "2023-03-19 17:20:50".to_string(),
            ..Default::default()
        };

        // 2. 同作样本本：标题相关的样本本应允许返回，排在正作下方
        let cand_sample_same = EhGalleryCandidate {
            gid: "2498123".to_string(),
            token: "sample_same".to_string(),
            title: "[Madoka Tsukumo] Shuerin to Ecchi (Blue Archive) [Sample]".to_string(),
            title_jpn: "[円つくも] シュエリンとえっち (ブルーアーカイブ) [見本]".to_string(),
            tags: vec!["artist:madoka tsukumo".to_string(), "parody:blue archive".to_string()],
            posted: "2023-03-19 17:20:50".to_string(),
            ..Default::default()
        };

        // 3. 同作者无关样本本 (シュポガキ)：剔除 (score <= -90000)，不进入候选池
        let cand_sample_unrelated = EhGalleryCandidate {
            gid: "3087512".to_string(),
            token: "sample_unrelated".to_string(),
            title: "(COMIC1☆25) [Tsukuten (Madoka Tsukumo)] Shupogaki o Wakaraseru Tsumori ga Gyaku ni Hamarareta Hanashi (Blue Archive) [Sample]".to_string(),
            title_jpn: "(COMIC1☆25) [つくてん (円つくも)] シュポガキを分からせるつもりが逆にハマられた話 (ブルーアーカイブ) [見本]".to_string(),
            tags: vec!["artist:madoka tsukumo".to_string(), "group:tsukuten".to_string(), "parody:blue archive".to_string()],
            posted: "2024-10-12 06:56:17".to_string(),
            ..Default::default()
        };

        let score_target = score_eh_candidate(&cand_target, &context, raw_title, expected_lang, &settings);
        let score_same = score_eh_candidate(&cand_sample_same, &context, raw_title, expected_lang, &settings);
        let score_unrelated = score_eh_candidate(&cand_sample_unrelated, &context, raw_title, expected_lang, &settings);

        assert!(score_target >= 7000, "Target gallery must have high score (>= 7000)");
        assert!(score_same < score_target, "Same work sample gallery must rank below target gallery");
        assert!(score_same > 0, "Same work sample gallery is retained in candidates pool (> 0)");
        assert!(score_unrelated <= -90000, "Unrelated work sample gallery MUST BE REJECTED (<= -90000)");
    }

    #[test]
    fn test_ehentai_shards_and_bilingual_split() {
        let t1 = "(C100) [サークルフィオレ (えかきびと)] 55の場合+1 (五等分の花嫁)";
        let ctx1 = preprocess_title(t1);
        let shards1 = generate_title_shards(&ctx1.main_title);
        assert!(shards1.contains(&"の場合".to_string()) || shards1.contains(&"場合".to_string()));

        let t2 = "[つくてん (円つくも)] [FANBOX] 2023-04-16 META陛下のえっちな漫画6p";
        let ctx2 = preprocess_title(t2);
        let shards2 = generate_title_shards(&ctx2.main_title);
        assert!(shards2.contains(&"META".to_string()));

        let t3 = "[きょくちょ局 (きょくちょ)] 私のハーレム計画♡︱我的后宫计划 (To LOVEる ダークネス)";
        let ctx3 = preprocess_title(t3);
        assert_eq!(ctx3.main_title, "私のハーレム計画");
    }

    #[test]
    fn test_ehentai_sponsored_pack_ranking_and_filtering() {
        let raw_title = "[ほうき星] Patreon-Fanbox 2025 [無修正]";
        let context = preprocess_title(raw_title);
        assert_eq!(context.has_real_work, false);
        assert_eq!(context.artist, "ほうき星");
        assert_eq!(context.platforms, vec!["Patreon".to_string(), "FANBOX".to_string()]);
        assert_eq!(context.date_marker, Some("2025".to_string()));

        let expected_lang = detect_title_expected_lang(raw_title);
        let settings = Settings {
            smart_lang_match: true,
            ..Default::default()
        };

        // Candidate 1: Both platforms match + 2025 matches + Author matches + Uncensored
        let mut cand1 = EhGalleryCandidate {
            gid: "1001".to_string(),
            token: "aaa".to_string(),
            title: "[Fanbox/Patreon] houk1se1 (2025.05 - 2025.12) [Uncensored]".to_string(),
            title_jpn: "[Fanbox/Patreon] ほうき星 (2025.05 - 2025.12) [無修正]".to_string(),
            tags: vec!["artist:houk1se1".to_string(), "language:japanese".to_string()],
            posted: "2025-12-31 12:00:00".to_string(),
            expunged: false,
            ..Default::default()
        };

        // Candidate 2: Year 2025 matches + Author matches (No platform keywords in title)
        let mut cand2 = EhGalleryCandidate {
            gid: "1002".to_string(),
            token: "bbb".to_string(),
            title: "[houk1se1] 2025/12 High-Res Original".to_string(),
            title_jpn: "[ほうき星] 2025/12 高解像度のオリジナル".to_string(),
            tags: vec!["artist:houk1se1".to_string(), "language:japanese".to_string()],
            posted: "2025-12-15 12:00:00".to_string(),
            expunged: false,
            ..Default::default()
        };

        // Candidate 3: 同作者旧年份 (2023 / 2024.12) 图包，因年份冲突扣分降位
        let mut cand3 = EhGalleryCandidate {
            gid: "2605272".to_string(),
            token: "ccc".to_string(),
            title: "[Fanbox/ Patreon] houk1se1 (- 2023.06 | Uncensored)".to_string(),
            title_jpn: "[Fanbox/Patreon] ほうき星 ( - 2023.06 | Uncensored)".to_string(),
            tags: vec!["artist:houk1se1".to_string(), "language:japanese".to_string()],
            posted: "2023-07-10 04:02:29".to_string(),
            expunged: false,
            ..Default::default()
        };

        // Candidate 4: 无关作者 (Misaka 12003)，应硬淘汰
        let mut cand4 = EhGalleryCandidate {
            gid: "9999".to_string(),
            token: "ddd".to_string(),
            title: "[Patreon/Fanbox] Misaka 12003 [2011-2025] (Uncensored)".to_string(),
            title_jpn: "[Patreon/Fanbox] 御坂12003の15年間[2011–2025](ほぼ修正)".to_string(),
            tags: vec!["artist:misaka12003".to_string(), "language:japanese".to_string()],
            posted: "2025-01-01 12:00:00".to_string(),
            expunged: false,
            ..Default::default()
        };

        // Candidate 5: 同作者但不含任何日期的图包 -> 允许保留作为低优先级兜底
        let mut cand5 = EhGalleryCandidate {
            gid: "1003".to_string(),
            token: "eee".to_string(),
            title: "[Fanbox/Patreon] houk1se1 [Uncensored]".to_string(),
            title_jpn: "[Fanbox/Patreon] ほうき星 [無修正]".to_string(),
            tags: vec!["artist:houk1se1".to_string(), "language:japanese".to_string()],
            posted: "2025-01-01 12:00:00".to_string(),
            expunged: false,
            ..Default::default()
        };

        cand1.score = score_eh_candidate(&cand1, &context, raw_title, expected_lang, &settings);
        cand2.score = score_eh_candidate(&cand2, &context, raw_title, expected_lang, &settings);
        cand3.score = score_eh_candidate(&cand3, &context, raw_title, expected_lang, &settings);
        cand4.score = score_eh_candidate(&cand4, &context, raw_title, expected_lang, &settings);
        cand5.score = score_eh_candidate(&cand5, &context, raw_title, expected_lang, &settings);

        // 无关作者硬淘汰 (<= -90000)，旧年份图包扣 -500 分作为下位保底保留
        assert!(cand4.score <= -90000, "Unrelated author MUST be rejected with score <= -90000");
        assert!(cand3.score > -90000, "Old year pack by same author is retained with -500 penalty");

        let mut list = vec![cand1, cand2, cand3, cand4, cand5];
        list.retain(|c| c.score > -90000);
        list.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| b.gid.cmp(&a.gid)));

        assert_eq!(list.len(), 4, "2 matching year packs, 1 dateless pack, and 1 penalized old-year pack should survive");
        assert_eq!(list[0].gid, "1001", "2025 Fanbox/Patreon pack must rank #1");
        assert!(list[0].score > 12000, "Candidate 1 score should be > 12000");
        assert_eq!(list[1].gid, "1003", "Dateless Fanbox/Patreon pack with double platforms must rank #2");
        assert!(list[1].score > list.iter().find(|c| c.gid == "2605272").unwrap().score, "Conflicting year pack must rank below dateless pack");
    }

    #[test]
    fn test_ehentai_houkisei_exact_vs_cross_year() {
        let raw_title = "[ほうき星] Patreon-Fanbox 2025 [無修正]";
        let context = preprocess_title(raw_title);
        let expected_lang = detect_title_expected_lang(raw_title);
        let settings = Settings {
            smart_lang_match: true,
            ..Default::default()
        };

        // Candidate 1: ほうき星fanbox 2024/08/07-2025/07/30 (Cross-year 2024-2025, single platform fanbox)
        let mut cand_cross_year = EhGalleryCandidate {
            gid: "3790009".to_string(),
            token: "aaa".to_string(),
            title: "ほうき星fanbox 2024/08/07-2025/07/30".to_string(),
            title_jpn: "".to_string(),
            tags: vec!["artist:houk1se1".to_string(), "language:japanese".to_string()],
            posted: "2026-02-15 00:33:36".to_string(),
            expunged: false,
            ..Default::default()
        };

        // Candidate 2: [Fanbox / Patreon] ほうき星 (2025.05 - 2025.12) (Exact year 2025, both platforms Fanbox & Patreon)
        let mut cand_exact_year = EhGalleryCandidate {
            gid: "3693513".to_string(),
            token: "bbb".to_string(),
            title: "[Fanbox / Patreon] houk1se1 (2025.05 - 2025.12)".to_string(),
            title_jpn: "[Fanbox / Patreon] ほうき星 (2025.05 - 2025.12)".to_string(),
            tags: vec!["artist:houk1se1".to_string(), "language:japanese".to_string()],
            posted: "2025-12-19 16:03:53".to_string(),
            expunged: false,
            ..Default::default()
        };

        cand_cross_year.score = score_eh_candidate(&cand_cross_year, &context, raw_title, expected_lang, &settings);
        cand_exact_year.score = score_eh_candidate(&cand_exact_year, &context, raw_title, expected_lang, &settings);

        assert_eq!(cand_exact_year.score > cand_cross_year.score, true, "Exact 2025 + double platforms MUST score higher");
    }


    #[test]
    fn test_ehentai_incomplete_secondary_flag() {
        let raw1 = "[サークル] テスト本 [ページ欠落]";
        let (_u, _t, _c, _s, _o, inc, _) = match_input_secondary_flags(&preprocess_title(raw1), raw1);
        assert!(inc, "Should recognize ページ欠落 as incomplete");

        let raw2 = "[サークル] テスト本 [Incomplete]";
        let (_, _, _, _, _, inc2, _) = match_input_secondary_flags(&preprocess_title(raw2), raw2);
        assert!(inc2, "Should recognize Incomplete as incomplete");

        let tags = vec!["incomplete".to_string()];
        let (_, _, _, _, _, cand_inc, _) = match_secondary_flags("テスト本", &tags);
        assert!(cand_inc, "Should recognize tag incomplete");

        let raw_ai = "[サークル] テスト本 [AI Generated]";
        let (_, _, _, _, _, _, is_ai) = match_input_secondary_flags(&preprocess_title(raw_ai), raw_ai);
        assert!(is_ai, "Should recognize [AI Generated]");

        let tags_ai = vec!["other:ai generated".to_string()];
        let (_, _, _, _, _, _, cand_ai) = match_secondary_flags("テスト本", &tags_ai);
        assert!(cand_ai, "Should recognize tag other:ai generated");
    }

    #[test]
    fn test_extract_gallery_candidates_utf8_boundary_safety() {
        // Construct HTML where multi-byte Japanese characters land exactly at 350 bytes offset from the match
        let padding = "あいうえおかきくけこ".repeat(40); // 3 bytes each
        let html = format!(
            r#"{}<a href="https://e-hentai.org/g/12345/abcdef1234/"><div class="glink">[ほうき星] テスト作品 2025</div></a>{}"#,
            padding, padding
        );
        let cands = extract_gallery_candidates(&html);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].gid, "12345");
        assert_eq!(cands[0].token, "abcdef1234");
    }

    #[test]
    fn test_ehentai_romaji_and_query_safety() {
        let t1 = "[Circle] Short - Very Detailed Romaji Subtitle";
        let ctx1 = preprocess_title(t1);
        assert_eq!(ctx1.main_title, "Short - Very Detailed Romaji Subtitle", "When neither side has kana, neither side is discarded");
        let slices1 = select_ordered_longest_slices(&ctx1.main_title, 4);
        assert_eq!(slices1, vec!["Short", "Very Detailed Romaji Subtitle"], "Slices must retain both parts in original order");

        // Test special symbol segmentation and original order restoration:
        let test_sym = "aaaaa❤bbbb，sss dsda eee";
        let slices_all = select_ordered_longest_slices(test_sym, 4);
        assert_eq!(slices_all, vec!["aaaaa", "bbbb", "sss dsda eee"], "Must segment by symbols and keep original order");

        // If term quota is 2: longest 2 are 'sss dsda eee' (12) and 'aaaaa' (5),
        // but they must be restored to original index order: 'aaaaa' then 'sss dsda eee'
        let slices_top2 = select_ordered_longest_slices(test_sym, 2);
        assert_eq!(slices_top2, vec!["aaaaa", "sss dsda eee"], "Top 2 longest slices must be reordered to original sequence");

        let t2 = "[Distance] Boku no Heroine (Boku no Hero Academia)";
        let ctx2 = preprocess_title(t2);
        assert_eq!(ctx2.artist, "Distance");
        assert_eq!(ctx2.main_title, "Boku no Heroine");
        assert_eq!(ctx2.has_real_work, true);

        // Test E-Hentai 5-term inclusion constraint
        let query_terms = vec![
            "artist:\"Distance\"".to_string(),
            "Boku".to_string(),
            "no".to_string(),
            "Heroine".to_string(),
            "Vol.1".to_string(),
            "Extra".to_string(),
            "-scat".to_string(),
        ];
        let safe = build_safe_eh_query(&query_terms);
        let tokens = tokenize_eh_terms(&safe);
        let inclusions: Vec<_> = tokens.iter().filter(|t| !t.starts_with('-')).collect();
        assert!(inclusions.len() <= 5, "Inclusion terms must not exceed 5, got {}", inclusions.len());
        assert!(tokens.contains(&"-scat".to_string()), "Exclusion terms must be preserved");
    }

    #[test]
    fn test_two_category_anchor_logic() {
        // CJK 类别测试
        let ctx_cjk = preprocess_title("私のハーレム計画");
        assert!(ctx_cjk.has_real_work);

        // 西文/混合类别测试
        let ctx_west = preprocess_title("Succubus (Original)");
        assert!(ctx_west.has_real_work);

        // 混合词按西文处理测试
        let ctx_mixed = preprocess_title("Fate100 Grand 同人誌");
        assert!(ctx_mixed.has_real_work);
    }

    #[test]
    fn test_ehentai_gid_pure_vs_fallback() {
        let t_pure = "[123456]";
        let ctx_pure = preprocess_title(t_pure);
        let gid_pure = extract_bracket_gid(t_pure).unwrap();
        let title_without_gid_pure = t_pure.replace(&format!("[{gid_pure}]"), "");
        let has_other_content_pure = !ctx_pure.artist.is_empty()
            || !ctx_pure.group.is_empty()
            || ctx_pure.has_real_work
            || title_without_gid_pure.trim().chars().count() >= 2;
        assert!(!has_other_content_pure, "Pure GID must be recognized as having no other content");
        assert_eq!(extract_bracket_gid("【2498122】").as_deref(), Some("2498122"));

        let t_num_artist = "[77] 東方幻想郷";
        let ctx_num_artist = preprocess_title(t_num_artist);
        assert_eq!(ctx_num_artist.artist, "77", "Short numeric author names (1-4 digits) must be parsed as artist, not GID");
        assert!(extract_bracket_gid(t_num_artist).is_none(), "Short numeric author must not be matched as GID");

        let t_num_artist2 = "[666] 秘密の花園";
        let ctx_num_artist2 = preprocess_title(t_num_artist2);
        assert_eq!(ctx_num_artist2.artist, "666");

        let t_fallback = "[Artist] Great Work [123456]";
        let ctx_fallback = preprocess_title(t_fallback);
        let gid_fallback = extract_bracket_gid(t_fallback).unwrap();
        let title_without_gid_fallback = t_fallback.replace(&format!("[{gid_fallback}]"), "");
        let has_other_content_fallback = !ctx_fallback.artist.is_empty()
            || !ctx_fallback.group.is_empty()
            || ctx_fallback.has_real_work
            || title_without_gid_fallback.trim().chars().count() >= 2;
        assert!(has_other_content_fallback, "Title with artist and work must fallback to normal search");
    }

    #[test]
    fn test_event_keywords_and_karasu_chan() {
        // 1. 展会保留词测试
        assert!(looks_like_event("超こみっくトレジャー2020"), "超こみっくトレジャー2020 must be recognized as event");
        assert!(looks_like_event("MyBestFriends17"), "MyBestFriends17 must be recognized as event");
        assert!(looks_like_event("my best friends"), "my best friends must be recognized as event");
        assert!(looks_like_event("mbf17"), "mbf17 must be recognized as event");
        assert!(looks_like_event("成年コミック"), "成年コミック must be recognized as event");

        let ctx_event = preprocess_title("(超こみっくトレジャー2020) [Artist] Great Work (MyBestFriends17) (成年コミック)");
        assert_eq!(ctx_event.artist, "Artist");
        assert_eq!(ctx_event.main_title, "Great Work");

        // 2. Karasu Chan 案例验证：包含作者名、日期和 emoji 特殊符号
        let t = "[Karasu Chan] 2021-11🐏";
        let ctx = preprocess_title(t);
        assert_eq!(ctx.artist, "Karasu Chan");
        assert_eq!(ctx.main_title, "2021-11🐏");
        assert!(ctx.has_real_work, "Karasu Chan title must not be stripped");
        assert_eq!(ctx.date_marker.as_deref(), Some("2021-11"));

        // 验证 Tier 1 查询包含作者和完整主标题
        let primary_work = if !ctx.main_title.is_empty() {
            ctx.main_title.clone()
        } else {
            ctx.core.clone()
        };
        let author_q = format!("artist:\"{}\"", ctx.artist);
        let q = format!("{} {}", author_q, primary_work);
        let safe_q = build_safe_eh_query(&[q]);
        assert!(safe_q.contains("artist:\"Karasu Chan\""));
        assert!(safe_q.contains("2021-11🐏"));
        
        let slices = select_ordered_longest_slices(&ctx.main_title, 4);
        assert_eq!(slices, vec!["2021-11🐏"]);
    }

    #[test]
    fn test_bilingual_romaji_chinese_search_cycle() {
        let t = "[Nigiri Usagi] Shinrei Spot ni Ittara Yabbai no ga Tsuita node Nekosogi Suidashite Morau Zoku [Kouhen] | 去了靈異地點後發現自己被髒東西附身於是就讓巫女把它全部吸出來【後編】[Chinese] [天帝哥個人漢化]";
        let ctx = preprocess_title(t);
        assert_eq!(ctx.artist, "Nigiri Usagi");
        assert_eq!(ctx.main_title, "Shinrei Spot ni Ittara Yabbai no ga Tsuita node Nekosogi Suidashite Morau Zoku");
        assert_eq!(
            ctx.secondary_title.as_deref(),
            Some("去了靈異地點後發現自己被髒東西附身於是就讓巫女把它全部吸出來")
        );

        let sec_ctx = build_secondary_context(&ctx, ctx.secondary_title.as_ref().unwrap());
        assert_eq!(sec_ctx.main_title, "去了靈異地點後發現自己被髒東西附身於是就讓巫女把它全部吸出來");
        assert_eq!(sec_ctx.artist, "Nigiri Usagi");
    }
    #[test]
    fn test_ehentai_shirauokei_raw_vs_chinese_arknights_ranking() {
        let raw_title = "[白魚京] 「皆の手」～スズラン～ (アークナイツ)";
        let context = preprocess_title(raw_title);
        let expected_lang = detect_title_expected_lang(raw_title);
        assert_eq!(expected_lang, ExpectedLang::Japanese);

        let settings = Settings {
            smart_lang_match: true,
            ..Default::default()
        };

        // Candidate 1: 3477147 (Chinese AI translation with author and parody)
        let mut cand1 = EhGalleryCandidate {
            gid: "3477147".to_string(),
            token: "111".to_string(),
            title: "[Shirokujichu (Shirauokei)] Mina no Te -Suzuran- (Arknights) [Chinese] [XueHuKING个人ai汉化自嵌]".to_string(),
            title_jpn: "[白魚京] 「皆の手」～スズラン～ (アークナイツ) [中国翻訳]".to_string(),
            tags: vec!["group:shirokujichu".to_string(), "artist:shirauokei".to_string(), "parody:arknights".to_string(), "language:chinese".to_string(), "language:translated".to_string()],
            posted: "2025-08-09 16:22:34".to_string(),
            ..Default::default()
        };

        // Candidate 2: 3276811 (Pure Japanese Raw, title only, no author prefix or parody)
        let mut cand2 = EhGalleryCandidate {
            gid: "3276811".to_string(),
            token: "222".to_string(),
            title: "「皆の手」～スズラン～".to_string(),
            title_jpn: "「皆の手」～スズラン～".to_string(),
            tags: vec!["language:japanese".to_string()],
            posted: "2025-03-16 01:25:33".to_string(),
            ..Default::default()
        };

        // Candidate 3: 3684831 (Chinese translation with author but partial title '皆の手' only)
        let mut cand3 = EhGalleryCandidate {
            gid: "3684831".to_string(),
            token: "333".to_string(),
            title: "[Shirokujichu (Shirauokei)] Mina no Te (Arknights) [Chinese] [堕樱汉化组] [Digital]".to_string(),
            title_jpn: "[白九時中 (白魚京)] 皆の手 (アークナイツ) [中国翻訳] [DL版]".to_string(),
            tags: vec!["group:shirokujichu".to_string(), "artist:shirauokei".to_string(), "parody:arknights".to_string(), "language:chinese".to_string(), "language:translated".to_string()],
            posted: "2025-12-14 08:48:41".to_string(),
            ..Default::default()
        };

        cand1.score = score_eh_candidate(&cand1, &context, raw_title, expected_lang, &settings);
        cand2.score = score_eh_candidate(&cand2, &context, raw_title, expected_lang, &settings);
        cand3.score = score_eh_candidate(&cand3, &context, raw_title, expected_lang, &settings);

        let mut list = vec![cand1, cand2, cand3];
        for cand in list.iter_mut() {
            let sim_score = calculate_candidate_levenshtein_score(
                &context,
                &cand.title,
                &cand.title_jpn,
            );
            cand.score += sim_score;
        }
        list.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| b.gid.cmp(&a.gid)));

        // Pure Japanese Raw ranks #1 over Chinese translation even when Chinese translation has author and parody tags.
        assert_eq!(list[0].gid, "3276811", "Japanese raw (3276811) must rank #1");
        assert!(list[0].score > list[1].score, "Raw score ({}) must be higher than Chinese translation score ({})", list[0].score, list[1].score);
    }

    #[test]
    fn test_ehentai_dl_scoring_rules() {
        let settings = Settings {
            smart_lang_match: true,
            ..Default::default()
        };

        // 场景 1：压缩包标题不含语言tag、不含dl标签（日文生肉）
        let raw1 = "[白魚京] 「皆の手」～スズラン～ (アークナイツ)";
        let ctx1 = preprocess_title(raw1);
        let lang1 = detect_title_expected_lang(raw1);
        assert_eq!(lang1, ExpectedLang::Japanese);

        // 1.1 生肉 DL 版：应获得生肉 DL +500 分
        let cand_raw_dl = EhGalleryCandidate {
            gid: "1".to_string(),
            title: "[Shirokujichu (Shirauokei)] Mina no Te -Suzuran- (Arknights) [Digital]".to_string(),
            title_jpn: "[白魚京] 「皆の手」～スズラン～ (アークナイツ) [DL版]".to_string(),
            tags: vec!["artist:shirauokei".to_string(), "parody:arknights".to_string(), "language:japanese".to_string()],
            ..Default::default()
        };
        // 1.2 中文 DL 版（其他语言含 DL）：不获得生肉 DL +500 分
        let cand_zh_dl = EhGalleryCandidate {
            gid: "2".to_string(),
            title: "[Shirokujichu (Shirauokei)] Mina no Te -Suzuran- (Arknights) [Chinese] [Digital]".to_string(),
            title_jpn: "[白魚京] 「皆の手」～スズラン～ (アークナイツ) [中国翻訳] [DL版]".to_string(),
            tags: vec!["artist:shirauokei".to_string(), "parody:arknights".to_string(), "language:chinese".to_string(), "language:translated".to_string()],
            ..Default::default()
        };
        let s_raw_dl = score_eh_candidate(&cand_raw_dl, &ctx1, raw1, lang1, &settings);
        let s_zh_dl = score_eh_candidate(&cand_zh_dl, &ctx1, raw1, lang1, &settings);
        assert!(s_raw_dl > s_zh_dl + 2000, "Raw DL must dominate Chinese DL by at least 2000 points");

        // 场景 2：压缩包标题含语言tag（中文汉化）
        let raw_zh = "[白魚京] 「皆の手」～スズラン～ (アークナイツ) [中国翻訳]";
        let ctx_zh = preprocess_title(raw_zh);
        let lang_zh = detect_title_expected_lang(raw_zh);
        assert_eq!(lang_zh, ExpectedLang::Chinese);

        // 2.1 英文 DL 版（其他语言含 DL）：不获得生肉 DL +500 分
        let cand_en_dl = EhGalleryCandidate {
            gid: "3".to_string(),
            title: "[Shirokujichu (Shirauokei)] Mina no Te -Suzuran- (Arknights) [English] [Digital]".to_string(),
            title_jpn: "[白魚京] 「皆の手」～スズラン～ (アークナイツ) [英訳] [DL版]".to_string(),
            tags: vec!["artist:shirauokei".to_string(), "parody:arknights".to_string(), "language:english".to_string(), "language:translated".to_string()],
            ..Default::default()
        };
        let s_en_dl = score_eh_candidate(&cand_en_dl, &ctx_zh, raw_zh, lang_zh, &settings);
        assert!(s_en_dl < 12000);
    }

    #[test]
    fn test_ehentai_search_syntax_and_regression_fixes() {
        // 1. "2000人の彼女" 不应被识别为年份剥离
        let ctx_2000 = preprocess_title("[作者] 2000人の彼女");
        assert_eq!(ctx_2000.main_title, "2000人の彼女");
        assert!(ctx_2000.date_marker.is_none());

        // 2. [英文社团 (日文画师)] 不将英文社团填入 artist: 槽位
        let ctx_fiore = preprocess_title("(C100) [Circle-FIORE (えかきびと)] 55の場合+1 (五等分の花嫁)");
        assert_eq!(ctx_fiore.group, "Circle-FIORE");
        assert_eq!(ctx_fiore.artist, "えかきびと");
        assert!(resolve_search_artist("", &ctx_fiore).is_none(), "Japanese artist must not cause group name to leak into artist: slot");

        // 3. E-Hentai 搜索词过滤 < 3 字节无引号英文助词，日期格式化仅输出年份避免产生 03/19 短词
        let safe_q = build_safe_eh_query(&[
            "artist:\"Distance\" Boku no Heroine ni Naru Hanashi".to_string(),
        ]);
        let toks = tokenize_eh_terms(&safe_q);
        assert!(!toks.contains(&"no".to_string()) && !toks.contains(&"ni".to_string()));
        assert_eq!(toks.len(), 5);
        assert_eq!(format_date_for_eh_search("2023-03-19"), "2023");

        // 4. "2022.02 (50P)" 不得误获 2025 年份加分；同作者仅撞 "はちゃんと" 必须被淘汰
        assert_eq!(evaluate_date_bonus(Some("2025"), "[ほうき星] Patreon 2022.02 (50P)", false), 0);
        let yui_raw = "[しぷおる] ゆいはちゃんと幸せですか (オリジナル) [DL版]";
        let yui_ctx = preprocess_title(yui_raw);
        let unrelated_mei = EhGalleryCandidate {
            gid: "999999".to_string(),
            token: "xxx".to_string(),
            title: "[Shipuolu] Mei wa Chanto Asobou".to_string(),
            title_jpn: "[しぷおる] めいはちゃんと遊ぼう".to_string(),
            tags: vec!["artist:shipuolu".to_string()],
            ..Default::default()
        };
        let mei_score = score_eh_candidate(&unrelated_mei, &yui_ctx, yui_raw, ExpectedLang::Japanese, &Settings::default());
        assert!(mei_score <= -90000, "Same-author work only sharing 'はちゃんと' must be rejected, got {mei_score}");

        // 5. 实测画廊回归：[白魚京] 「皆の手」～スズラン～ (アークナイツ) [Textless] 与 [ほうき星] Patreon-Fanbox 2025 [無修正]
        let settings = Settings {
            smart_lang_match: true,
            ..Default::default()
        };
        let raw_suzuran = "[白魚京] 「皆の手」～スズラン～ (アークナイツ) [Textless]";
        let ctx_suzuran = preprocess_title(raw_suzuran);
        let cand_suzuran = EhGalleryCandidate {
            gid: "3236921".to_string(),
            token: "b7e78e2cd6".to_string(),
            title: "「皆の手」～スズラン～".to_string(),
            title_jpn: String::new(),
            tags: vec![
                "language:japanese".to_string(),
                "parody:arknights".to_string(),
                "character:suzuran".to_string(),
                "artist:shirauokei".to_string(),
            ],
            ..Default::default()
        };
        let s_suzuran = score_eh_candidate(&cand_suzuran, &ctx_suzuran, raw_suzuran, detect_title_expected_lang(raw_suzuran), &settings);
        assert!(s_suzuran >= 7000, "Shirauokei Suzuran real gallery should score >= 7000, got {s_suzuran}");

        let raw_houki = "[ほうき星] Patreon-Fanbox 2025 [無修正]";
        let ctx_houki = preprocess_title(raw_houki);
        let cand_houki = EhGalleryCandidate {
            gid: "3693513".to_string(),
            token: "35250c4c1f".to_string(),
            title: "[Fanbox / Patreon] houk1se1 (2025.05 - 2025.12)".to_string(),
            title_jpn: "[Fanbox / Patreon] ほうき星 (2025.05 - 2025.12)".to_string(),
            tags: vec!["artist:houkisei".to_string(), "other:mosaic censorship".to_string()],
            ..Default::default()
        };
        let s_houki = score_eh_candidate(&cand_houki, &ctx_houki, raw_houki, detect_title_expected_lang(raw_houki), &settings);
        assert!(s_houki >= 10000, "Houkiboshi 2025 sponsored pack should score >= 10000, got {s_houki}");
    }

    #[test]
    fn test_ehentai_release_at_updated_at_and_upstream_version() {
        let info = plugin_info_json();
        assert_eq!(info.get("version").and_then(Value::as_str), Some("2.6.3"));
        assert_eq!(epoch_seconds_to_utc_timestamp("1613911943").as_deref(), Some("2021-02-21 12:52:23"));
        let now = current_utc_timestamp();
        assert_eq!(now.len(), 19, "current_utc_timestamp should format as YYYY-MM-DD HH:MM:SS, got: {now}");
        assert_eq!(&now[4..5], "-");
        assert_eq!(&now[10..11], " ");
    }
}
