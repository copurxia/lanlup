// --- ehdb-rs 单元测试 ---

#[cfg(test)]
mod tests {
    use crate::*;

    #[test]
    fn test_substring_edit_distance_exact_and_deformed() {
        // Case C 真实案例: 呼延灼ちゃんとHなをつくる話 (14字) vs 呼延灼ちゃんとHな同人誌をつくる話 (多出 "同人誌" 3字符)
        let query = normalize_string("呼延灼ちゃんとHなをつくる話");
        let candidate_title = normalize_string("[ニャリャポンガ (世界最速のパンダ)] 呼延灼ちゃんとHな同人誌をつくる話 (Fate／Grand Order) [中国翻訳] [DL版] [千禧美少女汉化]");
        let dist = min_substring_edit_distance(&query, &candidate_title);
        assert_eq!(dist, 3, "相差 '同人誌' 应该准确计算出距离为 3");

        // 模糊容错判定：长度 14 字符允许 3 字符差异，应匹配成功
        let match_result = fuzzy_match_title_tolerance(&query, &candidate_title, "");
        assert_eq!(match_result, Some(3), "14字符允许容差3，包含'同人誌'的真实数据库条目必须成功匹配");
    }

    #[test]
    fn test_substring_edit_distance_yuiha() {
        // 案例: “ゆいはちゃんと幸せです” vs “ゆいはちゃんと幸せだよ” (结尾2字符形变)
        let query = normalize_string("ゆいはちゃんと幸せです");
        let candidate_title = normalize_string("[Circle] ゆいはちゃんと幸せだよ [DL版]");
        let dist = min_substring_edit_distance(&query, &candidate_title);
        assert_eq!(dist, 2, "结尾 です 与 だよ 应该相差 2 个编辑操作");

        // 长度 10 字符允许 2 字符差异，应匹配成功
        let match_result = fuzzy_match_title_tolerance(&query, &candidate_title, "");
        assert_eq!(match_result, Some(2));
    }

    #[test]
    fn test_unrelated_rejection() {
        let query = normalize_string("呼延灼ちゃんとHなをつくる話");
        let unrelated = normalize_string("[Circle] 少女前線 アークナイツ 完全無関係本 [DL版]");
        let match_result = fuzzy_match_title_tolerance(&query, &unrelated, "");
        assert_eq!(match_result, None, "完全无关条目绝不能被误召回");
    }

    #[test]
    fn test_short_title_thresholds() {
        // 长度不足 4 字符不启用模糊容错
        let query_short = normalize_string("abc");
        let target = normalize_string("abx");
        assert_eq!(fuzzy_match_title_tolerance(&query_short, &target, ""), None);

        // 长度 6 字符 (< 10)，最多允许缺 1 字符
        let query_6 = normalize_string("あいうえおか");
        let target_diff1 = normalize_string("あいうえおき"); // 差 1 字
        let target_diff2 = normalize_string("あいうえくけ"); // 差 2 字
        assert_eq!(fuzzy_match_title_tolerance(&query_6, &target_diff1, ""), Some(1));
        assert_eq!(fuzzy_match_title_tolerance(&query_6, &target_diff2, ""), None);
    }

    #[test]
    fn test_generate_title_shards() {
        let shards = generate_title_shards("呼延灼ちゃんとHなをつくる話");
        assert!(shards.iter().any(|s| s.contains("呼延灼")));

        // 验证真实目标 "呼延灼ちゃんとHな同人誌をつくる話"（插入了'同人誌'3字符）
        let real_db_text = "呼延灼ちゃんとHな同人誌をつくる話";
        let hit_count = shards.iter().filter(|s| real_db_text.contains(s.as_str())).count();
        assert!(hit_count >= 1, "分片必须能够命中带有'同人誌'的真实数据库条目");

        let shards_55 = generate_title_shards("55の場合+1");
        assert!(shards_55.contains(&"の場合".to_string()));

        let shards_meta = generate_title_shards("META陛下のえっちな漫画6p");
        assert!(shards_meta.contains(&"META".to_string()));
    }

    #[test]
    fn test_diagnose_candidates() {
        let raw_title = "[白魚京] 「皆の手」～スズラン～ (アークナイツ) [Textless]";
        let context = preprocess_title(raw_title);
        let expected_lang = detect_title_expected_lang(raw_title);

        let row1 = QueryRow {
            values: [
                ("gid".into(), "3621880".into()),
                ("token".into(), "abc".into()),
                ("title".into(), "[Shirokujichu (Shirauokei)] Mina no Te -Suzuran- (Arknights)".into()),
                ("title_jpn".into(), "[白魚京] 「皆の手」～スズラン～ (アークナイツ)".into()),
                ("category".into(), "Doujinshi".into()),
                ("uploader".into(), "up".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2025-11-05 17:40:45+00".into()),
                ("tags".into(), r#"["group:shirokujichu", "artist:shirauokei", "parody:arknights", "character:suzuran", "language:japanese"]"#.into()),
            ].into_iter().collect(),
        };

        let row2 = QueryRow {
            values: [
                ("gid".into(), "3621881".into()),
                ("token".into(), "def".into()),
                ("title".into(), "[Shirokujichu (Shirauokei)] Mina no Te -Suzuran- (Arknights) [Textless]".into()),
                ("title_jpn".into(), "[白魚京] 「皆の手」～スズラン～ (アークナイツ) [Textless]".into()),
                ("category".into(), "Doujinshi".into()),
                ("uploader".into(), "up".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2025-11-05 17:41:17+00".into()),
                ("tags".into(), r#"["group:shirokujichu", "artist:shirauokei", "parody:arknights", "character:suzuran", "language:speechless"]"#.into()),
            ].into_iter().collect(),
        };

        let row3 = QueryRow {
            values: [
                ("gid".into(), "3684831".into()),
                ("token".into(), "ghi".into()),
                ("title".into(), "[Shirokujichu (Shirauokei)] Mina no Te -Suzuran- (Arknights) [Chinese] [堕樱汉化组]".into()),
                ("title_jpn".into(), "[白魚京] 「皆の手」～スズラン～ (アークナイツ) [中国翻訳]".into()),
                ("category".into(), "Doujinshi".into()),
                ("uploader".into(), "up".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2025-12-14 08:48:41+00".into()),
                ("tags".into(), r#"["group:shirokujichu", "artist:shirauokei", "parody:arknights", "character:suzuran", "language:chinese", "language:translated"]"#.into()),
            ].into_iter().collect(),
        };

        let row_ai = QueryRow {
            values: [
                ("gid".into(), "3477147".into()),
                ("token".into(), "ai".into()),
                ("title".into(), "[Shirokujichu (Shirauokei)] Mina no Te -Suzuran- (Arknights) [Chinese] [XueHuKING个人ai汉化自嵌]".into()),
                ("title_jpn".into(), "[白魚京] 「皆の手」～スズラン～ (アークナイツ) [中国翻訳]".into()),
                ("category".into(), "Doujinshi".into()),
                ("uploader".into(), "up".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2025-08-09 16:22:34+00".into()),
                ("tags".into(), r#"["group:shirokujichu", "artist:shirauokei", "parody:arknights", "character:suzuran", "language:chinese", "language:translated"]"#.into()),
            ].into_iter().collect(),
        };

        let ranked = rank_candidates(vec![row1.clone(), row2.clone(), row3.clone(), row_ai.clone()], &context, raw_title, expected_lang);

        assert_eq!(ranked[0].gid, "3621881", "Textless candidate must rank #1 when search expects Textless");
        assert_eq!(ranked[1].gid, "3621880", "Raw non-textless candidate must rank #2");
        assert_eq!(ranked[0].score - ranked[1].score, 1000, "Textless bonus must be exactly +1000 without duplicate extra_tokens inflation");

        let normal_raw = "[白魚京] 「皆の手」～スズラン～ (アークナイツ)";
        let normal_context = preprocess_title(normal_raw);
        let normal_lang = detect_title_expected_lang(normal_raw);
        let normal_ranked = rank_candidates(vec![row1, row2, row3, row_ai], &normal_context, normal_raw, normal_lang);
        assert_eq!(normal_ranked[0].gid, "3621880", "Standard raw candidate must rank #1 when not searching Textless");
    }

    #[test]
    fn test_ehdb_same_author_unrelated_filtering_plan_a() {
        let raw_title = "[ニャリャポンガ (世界最速のパンダ)] 呼延灼ちゃんとHなをつくる話 (Fate／Grand Order) [中国翻訳] [DL版] [千禧美少女汉化]";
        let context = preprocess_title(raw_title);
        assert_eq!(context.has_real_work, true);
        assert_eq!(context.artist, "世界最速のパンダ");
        assert_eq!(context.group, "ニャリャポンガ");

        let expected_lang = detect_title_expected_lang(raw_title);

        // Candidate 1: 正确画廊（含“同人誌”差异），应入选
        let row1 = QueryRow {
            values: [
                ("gid".into(), "3237741".into()),
                ("token".into(), "aaa".into()),
                ("title".into(), "[Nyala Ponga (Sekai Saisoku no Panda)] Huyan Zhuo-chan to H na Doujinshi o Tsukuru Hanashi (Fate/Grand Order) [Chinese] [Digital]".into()),
                ("title_jpn".into(), "[ニャリャポンガ (世界最速のパンダ)] 呼延灼ちゃんとHな同人誌をつくる話 (Fate/Grand Order) [中国翻訳] [DL版]".into()),
                ("category".into(), "Non-H".into()),
                ("uploader".into(), "test".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2025-02-14 07:28:21+00".into()),
                ("tags".into(), r#"["artist:sekai saisoku no panda", "group:nyala ponga", "language:chinese", "language:translated"]"#.into()),
            ].into_iter().collect(),
        };

        // Candidate 2: 同作者无关漫画（大凤），应剔除 (return None)
        let row2 = QueryRow {
            values: [
                ("gid".into(), "1911867".into()),
                ("token".into(), "bbb".into()),
                ("title".into(), "[Sekai Saisoku no Panda] Learning about the Female Genitalia with Taiho (Kantai Collection) [Chinese]".into()),
                ("title_jpn".into(), "[世界最速のパンダ] 大鳳ちゃんで学ぶ女性生殖器 (艦隊これくしょん -艦これ-) [中国翻訳]".into()),
                ("category".into(), "Non-H".into()),
                ("uploader".into(), "test".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2021-05-16 12:56:45+00".into()),
                ("tags".into(), r#"["artist:sekai saisoku no panda", "language:chinese"]"#.into()),
            ].into_iter().collect(),
        };

        // Candidate 3: 同作者无关漫画（爱里寿），应剔除
        let row3 = QueryRow {
            values: [
                ("gid".into(), "3054745".into()),
                ("token".into(), "ccc".into()),
                ("title".into(), "[Nyala Ponga (Sekai Saisoku no Panda)] Shimada Arisu-chan de Manabu Onnanoko no Jintai [English]".into()),
                ("title_jpn".into(), "[ニャリャポンガ (世界最速のパンダ)] 島田愛里寿ちゃんで学ぶ女の子の人体〈骨盤編〉上 [英訳]".into()),
                ("category".into(), "Non-H".into()),
                ("uploader".into(), "test".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2024-09-11 14:02:39+00".into()),
                ("tags".into(), r#"["artist:sekai saisoku no panda", "group:nyala ponga", "language:english"]"#.into()),
            ].into_iter().collect(),
        };

        let rows = vec![row1, row2, row3];
        let ranked = rank_candidates(rows, &context, raw_title, expected_lang);

        assert_eq!(ranked.len(), 1, "Only target gallery survives; unrelated works are eliminated");
        assert_eq!(ranked[0].gid, "3237741", "Candidate 1 must rank #1");
        assert!(ranked[0].score > 10000, "Score should be > 10000");
    }

    #[test]
    fn test_ehdb_sponsored_pack_ranking_and_filtering() {
        let raw_title = "[ほうき星] Patreon-Fanbox 2025 [無修正]";
        let context = preprocess_title(raw_title);
        assert_eq!(context.has_real_work, false);
        assert_eq!(context.artist, "ほうき星");
        assert_eq!(context.platforms, vec!["Patreon".to_string(), "FANBOX".to_string()]);
        assert_eq!(context.date_marker, Some("2025".to_string()));

        let expected_lang = detect_title_expected_lang(raw_title);

        // Candidate 1: Both platforms match + 2025 matches + Author matches + Uncensored
        let row1 = QueryRow {
            values: [
                ("gid".into(), "1001".into()),
                ("token".into(), "aaa".into()),
                ("title".into(), "[Fanbox/Patreon] houk1se1 (2025.05 - 2025.12) [Uncensored]".into()),
                ("title_jpn".into(), "[Fanbox/Patreon] ほうき星 (2025.05 - 2025.12) [無修正]".into()),
                ("category".into(), "Non-H".into()),
                ("uploader".into(), "up".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2025-12-31 12:00:00+00".into()),
                ("tags".into(), r#"["artist:houk1se1", "language:japanese"]"#.into()),
            ].into_iter().collect(),
        };

        // Candidate 2: Year 2025 matches + Author matches (No platform keywords in title)
        let row2 = QueryRow {
            values: [
                ("gid".into(), "1002".into()),
                ("token".into(), "bbb".into()),
                ("title".into(), "[houk1se1] 2025/12 High-Res Original".into()),
                ("title_jpn".into(), "[ほうき星] 2025/12 高解像度のオリジナル".into()),
                ("category".into(), "Non-H".into()),
                ("uploader".into(), "up".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2025-12-15 12:00:00+00".into()),
                ("tags".into(), r#"["artist:houk1se1", "language:japanese"]"#.into()),
            ].into_iter().collect(),
        };

        // Candidate 3: Previous year (2023) Fanbox/Patreon by same author
        let row3 = QueryRow {
            values: [
                ("gid".into(), "2605272".into()),
                ("token".into(), "ccc".into()),
                ("title".into(), "[Fanbox/ Patreon] houk1se1 (- 2023.06 | Uncensored)".into()),
                ("title_jpn".into(), "[Fanbox/Patreon] ほうき星 ( - 2023.06 | Uncensored)".into()),
                ("category".into(), "Non-H".into()),
                ("uploader".into(), "up".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2023-07-10 04:02:29+00".into()),
                ("tags".into(), r#"["artist:houk1se1", "language:japanese"]"#.into()),
            ].into_iter().collect(),
        };

        // Candidate 4: Unrelated author (Misaka 12003) with Patreon/Fanbox & 2025, filtered out
        let row4 = QueryRow {
            values: [
                ("gid".into(), "9999".into()),
                ("token".into(), "ddd".into()),
                ("title".into(), "[Patreon/Fanbox] Misaka 12003 [2011-2025] (Uncensored)".into()),
                ("title_jpn".into(), "[Patreon/Fanbox] 御坂12003の15年間[2011–2025](ほぼ無修正)".into()),
                ("category".into(), "Non-H".into()),
                ("uploader".into(), "up".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2025-01-01 12:00:00+00".into()),
                ("tags".into(), r#"["artist:misaka12003", "language:japanese"]"#.into()),
            ].into_iter().collect(),
        };

        // Candidate 5: 同作者但不含任何日期的图包 -> 允许保留作为低优先级兜底
        let row5 = QueryRow {
            values: [
                ("gid".into(), "1003".into()),
                ("token".into(), "eee".into()),
                ("title".into(), "[Fanbox/Patreon] houk1se1 [Uncensored]".into()),
                ("title_jpn".into(), "[Fanbox/Patreon] ほうき星 [無修正]".into()),
                ("category".into(), "Non-H".into()),
                ("uploader".into(), "up".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2025-01-01 12:00:00+00".into()),
                ("tags".into(), r#"["artist:houk1se1", "language:japanese"]"#.into()),
            ].into_iter().collect(),
        };

        let ranked = rank_candidates(vec![row1, row2, row3, row4, row5], &context, raw_title, expected_lang);

        // Different author is hard-filtered out; conflicting year (2023) is penalized (-500) as fallback
        assert!(!ranked.iter().any(|c| c.gid == "9999"), "Different author MUST be filtered out of generic sponsored packs!");
        assert!(ranked.iter().any(|c| c.gid == "2605272"), "Old year pack by same author is retained with -500 penalty as fallback");

        assert_eq!(ranked.len(), 4, "2 matching year packs, 1 dateless pack, and 1 penalized old-year pack should be in candidate pool");
        assert_eq!(ranked[0].gid, "1001", "2025 Fanbox/Patreon pack must rank #1");
        assert!(ranked[0].score > 12000, "Candidate 1 score should be > 12000");
        assert_eq!(ranked[1].gid, "1003", "Dateless Fanbox/Patreon pack with double platforms must rank #2");
        assert!(ranked[1].score > ranked.iter().find(|c| c.gid == "2605272").unwrap().score, "Conflicting year pack must rank below dateless pack");
    }

    #[test]
    fn test_ehdb_houkisei_exact_vs_cross_year() {
        let raw_title = "[ほうき星] Patreon-Fanbox 2025 [無修正]";
        let context = preprocess_title(raw_title);
        let expected_lang = detect_title_expected_lang(raw_title);

        // Candidate 1: ほうき星fanbox 2024/08/07-2025/07/30 (Cross-year 2024-2025, single platform fanbox)
        let row_cross_year = QueryRow {
            values: [
                ("gid".into(), "3790009".into()),
                ("token".into(), "aaa".into()),
                ("title".into(), "ほうき星fanbox 2024/08/07-2025/07/30".into()),
                ("title_jpn".into(), "".into()),
                ("category".into(), "Non-H".into()),
                ("uploader".into(), "up".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2026-02-15 00:33:36+00".into()),
                ("tags".into(), r#"["artist:houk1se1", "language:japanese"]"#.into()),
            ].into_iter().collect(),
        };

        // Candidate 2: [Fanbox / Patreon] ほうき星 (2025.05 - 2025.12) (Exact year 2025, both platforms Fanbox & Patreon)
        let row_exact_year = QueryRow {
            values: [
                ("gid".into(), "3693513".into()),
                ("token".into(), "bbb".into()),
                ("title".into(), "[Fanbox / Patreon] houk1se1 (2025.05 - 2025.12)".into()),
                ("title_jpn".into(), "[Fanbox / Patreon] ほうき星 (2025.05 - 2025.12)".into()),
                ("category".into(), "Non-H".into()),
                ("uploader".into(), "up".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2025-12-19 16:03:53+00".into()),
                ("tags".into(), r#"["artist:houk1se1", "language:japanese"]"#.into()),
            ].into_iter().collect(),
        };

        let ranked = rank_candidates(vec![row_cross_year, row_exact_year], &context, raw_title, expected_lang);

        assert_eq!(ranked[0].gid, "3693513", "Candidate 2 with exact 2025 date and double platforms MUST rank #1");
        assert_eq!(ranked[1].gid, "3790009", "Candidate 1 with cross-year date and single platform must rank below Candidate 2");
    }

    #[test]
    fn test_ehdb_sample_and_unrelated_filtering() {
        let raw_title = "[つくてん (円つくも)] [FANBOX] 2023-03-19 シュエリンとえっち (ブルーアーカイブ)";
        let context = preprocess_title(raw_title);
        let expected_lang = detect_title_expected_lang(raw_title);

        // 1. Target gallery: 目标本子完整版
        let row_target = QueryRow {
            values: [
                ("gid".into(), "2498122".into()),
                ("token".into(), "target".into()),
                ("title".into(), "[Madoka Tsukumo] Shuerin to Ecchi (Blue Archive)".into()),
                ("title_jpn".into(), "[円つくも] シュエリンとえっち (ブルーアーカイブ)".into()),
                ("category".into(), "Non-H".into()),
                ("uploader".into(), "up".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2023-03-19 17:20:50+00".into()),
                ("tags".into(), r#"["artist:madoka tsukumo", "parody:blue archive"]"#.into()),
            ].into_iter().collect(),
        };

        // 2. 同作样本本：标题相关的样本本应允许返回，排在正作下方
        let row_sample_same = QueryRow {
            values: [
                ("gid".into(), "2498123".into()),
                ("token".into(), "sample_same".into()),
                ("title".into(), "[Madoka Tsukumo] Shuerin to Ecchi (Blue Archive) [Sample]".into()),
                ("title_jpn".into(), "[円つくも] シュエリンとえっち (ブルーアーカイブ) [見本]".into()),
                ("category".into(), "Non-H".into()),
                ("uploader".into(), "up".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2023-03-19 17:20:50+00".into()),
                ("tags".into(), r#"["artist:madoka tsukumo", "parody:blue archive"]"#.into()),
            ].into_iter().collect(),
        };

        // 3. 同作者无关样本本 (シュポガキ)：剔除，不进入候选池
        let row_sample_unrelated = QueryRow {
            values: [
                ("gid".into(), "3087512".into()),
                ("token".into(), "sample_unrelated".into()),
                ("title".into(), "(COMIC1☆25) [Tsukuten (Madoka Tsukumo)] Shupogaki o Wakaraseru Tsumori ga Gyaku ni Hamarareta Hanashi (Blue Archive) [Sample]".into()),
                ("title_jpn".into(), "(COMIC1☆25) [つくてん (円つくも)] シュポガキを分からせるつもりが逆にハマられた話 (ブルーアーカイブ) [見本]".into()),
                ("category".into(), "Non-H".into()),
                ("uploader".into(), "up".into()),
                ("thumb".into(), "".into()),
                ("posted".into(), "2024-10-12 06:56:17+00".into()),
                ("tags".into(), r#"["artist:madoka tsukumo", "group:tsukuten", "parody:blue archive"]"#.into()),
            ].into_iter().collect(),
        };

        let ranked = rank_candidates(vec![row_target, row_sample_same, row_sample_unrelated], &context, raw_title, expected_lang);

        assert_eq!(ranked.len(), 2, "Only target gallery and same work sample gallery should survive");
        assert_eq!(ranked[0].gid, "2498122", "Target gallery must rank #1");
        assert_eq!(ranked[1].gid, "2498123", "Same work sample gallery must rank #2");
        assert!(ranked[0].score > ranked[1].score, "Target gallery score must be higher than sample gallery score");
        assert!(!ranked.iter().any(|c| c.gid == "3087512"), "Unrelated work sample gallery MUST be filtered out");
    }


    #[test]
    fn test_ehdb_incomplete_secondary_flag() {
        let raw1 = "[サークル] テスト本 [ページ欠落]";
        let (_u, _t, _c, _s, _o, inc, _) = match_input_secondary_flags(&preprocess_title(raw1), raw1);
        assert!(inc, "Should recognize ページ欠落 as incomplete");

        let raw2 = "[サークル] テスト本 [Incomplete]";
        let (_, _, _, _, _, inc2, _) = match_input_secondary_flags(&preprocess_title(raw2), raw2);
        assert!(inc2, "Should recognize Incomplete as incomplete");

        let (_, _, _, _, _, cand_inc, _) = match_secondary_flags("テスト本", r#"["incomplete"]"#);
        assert!(cand_inc, "Should recognize tag incomplete");

        let raw_ai = "[サークル] テスト本 [AI Generated]";
        let (_, _, _, _, _, _, is_ai) = match_input_secondary_flags(&preprocess_title(raw_ai), raw_ai);
        assert!(is_ai, "Should recognize [AI Generated]");

        let (_, _, _, _, _, _, cand_ai) = match_secondary_flags("テスト本", r#"["other:ai generated"]"#);
        assert!(cand_ai, "Should recognize tag other:ai generated");
    }

    #[test]
    fn test_ehdb_utf8_char_boundary_date_strip() {
        let s1 = "2024年作品";
        let res1 = strip_leading_date_prefix(s1);
        assert_eq!(res1, "作品", "Should cleanly strip 2024年 without UTF-8 boundary panic");

        let s2 = "2024年10月01日～冬の思い出";
        let res2 = strip_leading_date_prefix(s2);
        assert_eq!(res2, "冬の思い出");
    }

    #[test]
    fn test_ehdb_romaji_and_bilingual_length_precedence() {
        let t1 = "[Circle] Short - Very Detailed Romaji Subtitle";
        let ctx1 = preprocess_title(t1);
        assert_eq!(ctx1.main_title, "Short - Very Detailed Romaji Subtitle", "When neither side has kana, neither side is discarded");
        let slices1 = select_ordered_longest_slices(&ctx1.main_title, 4);
        assert_eq!(slices1, vec!["Short", "Very Detailed Romaji Subtitle"]);

        let test_sym = "aaaaa❤bbbb，sss dsda eee";
        let slices_all = select_ordered_longest_slices(test_sym, 4);
        assert_eq!(slices_all, vec!["aaaaa", "bbbb", "sss dsda eee"]);
        let slices_top2 = select_ordered_longest_slices(test_sym, 2);
        assert_eq!(slices_top2, vec!["aaaaa", "sss dsda eee"]);

        let t2 = "[Distance] Boku no Heroine (Boku no Hero Academia)";
        let ctx2 = preprocess_title(t2);
        assert_eq!(ctx2.artist, "Distance");
        assert_eq!(ctx2.main_title, "Boku no Heroine");
        assert_eq!(ctx2.has_real_work, true);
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
    fn test_ehdb_gid_pure_vs_fallback() {
        let t_pure = "[123456]";
        let ctx_pure = preprocess_title(t_pure);
        let gid_pure = extract_bracket_gid(t_pure).unwrap();
        assert_eq!(gid_pure, "123456");
        let title_without_gid_pure = t_pure.replace(&format!("[{gid_pure}]"), "");
        let has_other_content_pure = !ctx_pure.artist.is_empty()
            || !ctx_pure.group.is_empty()
            || ctx_pure.has_real_work
            || title_without_gid_pure.trim().chars().count() >= 2;
        assert!(!has_other_content_pure, "Pure GID must be recognized as having no other content");

        let t_fallback = "[Artist] Great Work [123456]";
        let ctx_fallback = preprocess_title(t_fallback);
        let gid_fallback = extract_bracket_gid(t_fallback).unwrap();
        assert_eq!(gid_fallback, "123456");
        let title_without_gid_fallback = t_fallback.replace(&format!("[{gid_fallback}]"), "");
        let has_other_content_fallback = !ctx_fallback.artist.is_empty()
            || !ctx_fallback.group.is_empty()
            || ctx_fallback.has_real_work
            || title_without_gid_fallback.trim().chars().count() >= 2;
        assert!(has_other_content_fallback, "Title with artist and work must fallback to normal search");

        // 1~4 位短数字作者名（如 [77]、[666]）不能被识别为 GID，而是正确作为画师名
        let t_num_artist = "[77] 東方幻想郷";
        let ctx_num_artist = preprocess_title(t_num_artist);
        assert_eq!(ctx_num_artist.artist, "77", "Short numeric author names (1-4 digits) must be parsed as artist, not GID");
        assert!(extract_bracket_gid(t_num_artist).is_none(), "Short numeric author must not be extracted as GID");

        let t_num_artist2 = "[666] 秘密の花園";
        let ctx_num_artist2 = preprocess_title(t_num_artist2);
        assert_eq!(ctx_num_artist2.artist, "666");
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
        let t_karasu = "[Karasu Chan] 2021-11🐏";
        let ctx_karasu = preprocess_title(t_karasu);
        assert_eq!(ctx_karasu.artist, "Karasu Chan");
        assert_eq!(ctx_karasu.main_title, "2021-11🐏");
        assert!(ctx_karasu.has_real_work, "Karasu Chan title must not be stripped");
        assert_eq!(ctx_karasu.date_marker.as_deref(), Some("2021-11"));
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
    fn test_ehdb_shirauokei_raw_vs_chinese_arknights_ranking() {
        let raw_title = "[白魚京] 「皆の手」～スズラン～ (アークナイツ)";
        let context = preprocess_title(raw_title);
        let expected_lang = detect_title_expected_lang(raw_title);
        assert_eq!(expected_lang, ExpectedLang::Japanese);

        let row1 = QueryRow {
            values: [
                ("gid".into(), "3477147".into()),
                ("token".into(), "111".into()),
                ("title".into(), "[Shirokujichu (Shirauokei)] Mina no Te -Suzuran- (Arknights) [Chinese] [XueHuKING个人ai汉化自嵌]".into()),
                ("title_jpn".into(), "[白魚京] 「皆の手」～スズラン～ (アークナイツ) [中国翻訳]".into()),
                ("posted".into(), "2025-08-09 16:22:34".into()),
                ("tags".into(), r#"["group:shirokujichu", "artist:shirauokei", "parody:arknights", "language:chinese", "language:translated"]"#.into()),
            ].into_iter().collect(),
        };

        let row2 = QueryRow {
            values: [
                ("gid".into(), "3276811".into()),
                ("token".into(), "222".into()),
                ("title".into(), "「皆の手」～スズラン～".into()),
                ("title_jpn".into(), "「皆の手」～スズラン～".into()),
                ("posted".into(), "2025-03-16 01:25:33".into()),
                ("tags".into(), r#"["language:japanese"]"#.into()),
            ].into_iter().collect(),
        };

        let row3 = QueryRow {
            values: [
                ("gid".into(), "3684831".into()),
                ("token".into(), "333".into()),
                ("title".into(), "[Shirokujichu (Shirauokei)] Mina no Te (Arknights) [Chinese] [堕樱汉化组] [Digital]".into()),
                ("title_jpn".into(), "[白九時中 (白魚京)] 皆の手 (アークナイツ) [中国翻訳] [DL版]".into()),
                ("posted".into(), "2025-12-14 08:48:41".into()),
                ("tags".into(), r#"["group:shirokujichu", "artist:shirauokei", "parody:arknights", "language:chinese", "language:translated"]"#.into()),
            ].into_iter().collect(),
        };

        let ranked = rank_candidates(vec![row1, row2, row3], &context, raw_title, expected_lang);
        assert!(!ranked.is_empty());
        assert_eq!(ranked[0].gid, "3276811", "Pure Japanese raw (3276811) must rank #1 over Chinese translation");
        assert!(ranked[0].score > ranked[1].score);
    }

    #[test]
    fn test_ehdb_dl_scoring_rules() {
        let raw1 = "[白魚京] 「皆の手」～スズラン～ (アークナイツ)";
        let ctx1 = preprocess_title(raw1);
        let lang1 = detect_title_expected_lang(raw1);
        assert_eq!(lang1, ExpectedLang::Japanese);

        let row_raw_dl = QueryRow {
            values: [
                ("gid".into(), "1".into()),
                ("token".into(), "a".into()),
                ("title".into(), "[Shirokujichu (Shirauokei)] Mina no Te -Suzuran- (Arknights) [Digital]".into()),
                ("title_jpn".into(), "[白魚京] 「皆の手」～スズラン～ (アークナイツ) [DL版]".into()),
                ("posted".into(), "2025-01-01 00:00:00".into()),
                ("tags".into(), r#"["artist:shirauokei", "parody:arknights", "language:japanese"]"#.into()),
            ].into_iter().collect(),
        };

        let row_zh_dl = QueryRow {
            values: [
                ("gid".into(), "2".into()),
                ("token".into(), "b".into()),
                ("title".into(), "[Shirokujichu (Shirauokei)] Mina no Te -Suzuran- (Arknights) [Chinese] [Digital]".into()),
                ("title_jpn".into(), "[白魚京] 「皆の手」～スズラン～ (アークナイツ) [中国翻訳] [DL版]".into()),
                ("posted".into(), "2025-01-01 00:00:00".into()),
                ("tags".into(), r#"["artist:shirauokei", "parody:arknights", "language:chinese", "language:translated"]"#.into()),
            ].into_iter().collect(),
        };

        let ranked = rank_candidates(vec![row_raw_dl, row_zh_dl], &ctx1, raw1, lang1);
        assert_eq!(ranked[0].gid, "1", "Raw DL must rank #1 over Chinese DL");
        assert!(ranked[0].score > ranked[1].score + 2000);
    }

    #[test]
    fn test_ehdb_regressions_date_concat_romaji_slice_and_stopwords() {
        // 1. 防止 "2022.02 (50P)" 数字拼接成 "20220250" 误命中 "2025"
        assert_eq!(evaluate_date_bonus(Some("2025"), "[ほうき星] Patreon 2022.02 (50P)", false), 0);
        assert!(has_conflicting_date(Some("2025"), "[ほうき星] Patreon 2022.02 (50P)"));
        assert_eq!(evaluate_date_bonus(Some("2025"), "[Fanbox/Patreon] ほうき星 (2025.05 - 2025.12)", false), 4500);
        assert_eq!(evaluate_date_bonus(Some("2025"), "[Fanbox] ほうき星 (2024.08 - 2025.07)", false), 3500);

        // 2. 罗马音输入切片必须能命中同时拥有日文标题与罗马音标题的候选画廊
        let romaji_ctx = preprocess_title("[Nigiri Usagi] Shinrei Spot ni Ittara Yabbai♡Nekosogi Suidashite");
        let cand_en = preprocess_title("[Nigiri Usagi] Shinrei Spot ni Ittara Yabbai no ga Tsuita");
        let cand_jp = preprocess_title("[にぎりうさぎ] 心霊スポットに行ったらヤッバイのが憑いた");
        let (any_slice, _, strong) = evaluate_slice_and_kw_match_both(
            &romaji_ctx,
            &cand_en.normalized_main_title,
            &cand_en.normalized_core,
            &cand_jp.normalized_main_title,
            &cand_jp.normalized_core,
            true,
        );
        assert!(any_slice && strong, "Romaji slices must match English title even when Japanese title is non-empty");

        // 3. 停用词 "はちゃんと" / "の同人誌を" 不能通过最低相关性关卡
        assert!(!has_minimal_title_relevance(
            "ゆいはちゃんと幸せですか",
            &normalize_string("めいはちゃんと遊ぼう"),
            ""
        ));
        assert!(has_minimal_title_relevance(
            "ゆいはちゃんと幸せですか",
            &normalize_string("ゆいはちゃんと幸せだよ"),
            ""
        ));

        // 4. 分数斜杠 "5/5の場合+1" 不得被拆成双语副标题；oneshot 支持纯 "gid/token"
        let frac_ctx = preprocess_title("(C100) [サークルフィオレ (えかきびと)] 5/5の場合+1 (五等分の花嫁)");
        assert_eq!(frac_ctx.main_title, "5/5の場合+1");
        assert!(frac_ctx.secondary_title.is_none());
        let exact = extract_exact_gallery("2498122/abcdef1234").unwrap();
        assert_eq!(exact.gid, "2498122");
        assert_eq!(exact.token, "abcdef1234");

        // 5. 2 字符画师名生成的 SQL 不得包含裸 `%77%` / `%白魚%` 全表扫描模式
        let sql_ascii2 = build_author_group_sql("77", "").unwrap();
        assert!(sql_ascii2.contains("title_tsv @@ to_tsquery"), "2-char ASCII author should use title_tsv GIN index: {sql_ascii2}");
        assert!(!sql_ascii2.contains("'%77%'"));
        let sql_cjk2 = build_author_group_sql("白魚", "").unwrap();
        assert!(!sql_cjk2.contains("'%白魚%'"), "2-char CJK author must use bracketed >=3-char trgm patterns: {sql_cjk2}");

        // 6. 复用 ehlogin 前置钩子，提供 enablepanda 里站评论回退开关
        let info = plugin_info_json();
        let pre = info.get("pre").and_then(Value::as_array).unwrap();
        assert!(pre.iter().any(|p| p.as_str() == Some("ehlogin")));
        let params = info.get("parameters").and_then(Value::as_array).unwrap();
        assert!(params.iter().any(|p| p.get("name").and_then(Value::as_str) == Some("enablepanda")));
        assert!(!params.iter().any(|p| p.get("name").and_then(Value::as_str) == Some("eh_cookie")));
    }

    #[test]
    fn test_ehdb_sanitized_slash_author_sql_and_scoring() {
        // 用例 11: 文件系统将 ` / ` 清洗为 3 个连续空格 `[百花星彩メメちゃん   sarena] 板垣カノエ SSR`
        let raw = "[百花星彩メメちゃん   sarena] 板垣カノエ SSR";
        let ctx = preprocess_title(raw);
        assert_eq!(ctx.artist, "百花星彩メメちゃん   sarena");
        assert_eq!(ctx.main_title, "板垣カノエ SSR");

        let auth_sql = build_author_group_sql(&ctx.artist, &ctx.group).unwrap();
        assert!(
            auth_sql.contains("'%百花星彩メメちゃん%sarena%'"),
            "Whitespace in author name should convert to SQL wildcard % while keeping trgm-indexed segments: {auth_sql}"
        );
        assert!(
            auth_sql.contains("'artist:sarena'") && auth_sql.contains("'group:sarena'"),
            "Multi-space ASCII alias in non-ASCII author should also populate JSONB tag lookup: {auth_sql}"
        );
        assert!(
            !auth_sql.contains("'%百花星彩メメちゃん   sarena%'"),
            "Literal triple spaces must not remain in ILIKE pattern: {auth_sql}"
        );

        // 保护：单空格的短词 `"A B"` 不得拆成无三元组的 `'%A%B%'`
        let short_space_sql = build_name_title_sql("A B").unwrap();
        assert!(short_space_sql.contains("'%A B%'"), "Short whitespace tokens without >=3 alnum run must stay intact: {short_space_sql}");
        assert!(!short_space_sql.contains("'%A%B%'"));

        // 保护：纯 ASCII 多空格作者名（如 "Nigiri   Usagi"）折叠标签空格且不误拆成单字 tag
        let ascii_ms_sql = build_author_group_sql("Nigiri   Usagi", "").unwrap();
        assert!(ascii_ms_sql.contains("'artist:nigiri usagi'"), "Collapsed ASCII tag expected: {ascii_ms_sql}");
        assert!(ascii_ms_sql.contains("'%Nigiri%Usagi%'"), "Wildcard title match expected: {ascii_ms_sql}");
        assert!(!ascii_ms_sql.contains("'artist:usagi'"));

        // 召回后在内存侧应直接高置信命中并得到 19400 分
        let row = QueryRow {
            values: [
                ("gid".into(), "4081107".into()),
                ("token".into(), "abcdef1234".into()),
                ("title".into(), "[Hyakkaseisai Meme-chan / sarena] Itagaki Kanoe SSR".into()),
                ("title_jpn".into(), "[百花星彩メメちゃん / sarena] 板垣カノエ SSR".into()),
                ("posted".into(), "2026-07-27 19:42:59".into()),
                ("tags".into(), r#"["language:japanese"]"#.into()),
            ].into_iter().collect(),
        };
        let prepared = vec![PreparedDbRow::from_row(row.clone()).unwrap()];
        let expected_lang = detect_title_expected_lang(raw);
        assert!(prepared_rows_have_confident_match(&prepared, &ctx, None, raw, expected_lang));
        let ranked = rank_candidates(vec![row], &ctx, raw, expected_lang);
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].gid, "4081107");
        assert_eq!(ranked[0].score, 19400);
    }

    #[test]
    fn test_ehdb_two_char_strict_vs_loose_and_punct_regex() {
        // 用例 12: [Peθ (もず)] 聖槍抜錨 (FateGrand Order) [中国翻訳] [DL版]
        let raw = "[Peθ (もず)] 聖槍抜錨 (FateGrand Order) [中国翻訳] [DL版]";
        let ctx = preprocess_title(raw);
        assert_eq!(ctx.group, "Peθ");
        assert_eq!(ctx.artist, "もず");
        assert_eq!(ctx.main_title, "聖槍抜錨");

        // 1. 精准交集 SQL（Tier 2a）：必须使用 AND 连接社团与闭括号画师，且不含半开 `%(もず%`
        let ga_sql = build_group_and_artist_sql(&ctx.artist, &ctx.group).unwrap();
        assert!(ga_sql.contains(" AND "), "Group+Artist intersection must use AND: {ga_sql}");
        assert!(ga_sql.contains("'%Peθ%'"));
        assert!(ga_sql.contains("'%(もず)%'"));
        assert!(!ga_sql.contains("'%(もず%'"), "Strict 2-char artist must not use half-open prefix wildcard: {ga_sql}");
        assert!(!ga_sql.contains("'%もず)%'"), "Strict 2-char artist must not use half-open suffix wildcard: {ga_sql}");

        // 2. 严格单边 OR（Tier 2b）与宽松兜底 OR（Tier 2c）并存：宽松版保留半开模式以兼容 `[白魚]`→`[白魚京]` 等脏数据
        let strict_or = build_author_group_sql_strict(&ctx.artist, &ctx.group).unwrap();
        let loose_or = build_author_group_sql(&ctx.artist, &ctx.group).unwrap();
        assert_ne!(strict_or, loose_or);
        assert!(strict_or.contains("'%(もず)%'") && !strict_or.contains("'%(もず%'"));
        assert!(loose_or.contains("'%(もず%'"), "Loose fallback must preserve half-open pattern for dirty/abbreviated names");

        // 3. 有界间隙正则匹配 `"聖槍"抜錨` 及原始 HTML 实体 `&quot;聖槍&quot;抜錨`
        let regex_pat = build_punct_tolerant_title_regex(&ctx.main_title).unwrap();
        assert_eq!(
            regex_pat,
            "聖(?:&[a-zA-Z0-9#]{2,7};|.){0,3}槍(?:&[a-zA-Z0-9#]{2,7};|.){0,3}抜(?:&[a-zA-Z0-9#]{2,7};|.){0,3}錨"
        );
        let re = Regex::new(&regex_pat).unwrap();
        assert!(re.is_match(r#"[Peθ (もず)] "聖槍"抜錨 (Fate/Grand Order) [中国翻訳] [DL版]"#));
        assert!(re.is_match("[Peθ (もず)] &quot;聖槍&quot;抜錨 (Fate/Grand Order) [中国翻訳] [DL版]"));
        assert!(re.is_match("[Peθ (もず)] 「聖槍」・抜錨"));
        assert!(!re.is_match("[Peθ (もず)] 聖なる槍を掲げて遠くまで抜錨する話"));
        // 保护：过短标题（<3 CJK / <4 ASCII）不生成正则
        assert!(build_punct_tolerant_title_regex("聖槍").is_none());
        assert!(build_punct_tolerant_title_regex("SSR").is_none());

        // 4. 真实 PostgreSQL 原始记录（含 &quot; 与 &amp; 实体）经 html_unescape 后应高置信命中并正确评分与展示
        let row_zh = QueryRow {
            values: [
                ("gid".into(), "1853228".into()),
                ("token".into(), "aaa".into()),
                ("title".into(), "[Peθ (Mozu)] &quot;Seisou&quot; Batsubyou (Fate/Grand Order) [Chinese] [空中貓製作室 &amp; 不咕鸟汉化组] [Digital]".into()),
                ("title_jpn".into(), "[Peθ (もず)] &quot;聖槍&quot;抜錨 (Fate/Grand Order) [中国翻訳] [DL版]".into()),
                ("posted".into(), "2021-02-21 12:52:23+00".into()),
                ("tags".into(), r#"["language:chinese", "language:translated", "parody:fate grand order"]"#.into()),
            ].into_iter().collect(),
        };
        let row_jp_dl = QueryRow {
            values: [
                ("gid".into(), "1916574".into()),
                ("token".into(), "bbb".into()),
                ("title".into(), "[Peθ (Mozu)] &quot;Seisou&quot; Batsubyou (Fate/Grand Order) [Digital]".into()),
                ("title_jpn".into(), "[Peθ (もず)] &quot;聖槍&quot;抜錨 (Fate/Grand Order) [DL版]".into()),
                ("posted".into(), "2021-05-23 16:47:06+00".into()),
                ("tags".into(), r#"["language:japanese", "parody:fate grand order"]"#.into()),
            ].into_iter().collect(),
        };
        let expected_lang = detect_title_expected_lang(raw);
        let prepared = vec![PreparedDbRow::from_row(row_zh.clone()).unwrap()];
        assert_eq!(prepared[0].title_jpn, r#"[Peθ (もず)] "聖槍"抜錨 (Fate/Grand Order) [中国翻訳] [DL版]"#);
        assert!(prepared[0].title.contains("[空中貓製作室 & 不咕鸟汉化组]"));
        assert!(prepared_rows_have_confident_match(&prepared, &ctx, None, raw, expected_lang));
        let ranked = rank_candidates(vec![row_jp_dl, row_zh], &ctx, raw, expected_lang);
        assert_eq!(ranked[0].gid, "1853228");
        assert_eq!(ranked[0].score, 22800);
        assert_eq!(ranked[1].gid, "1916574");
        assert_eq!(ranked[1].score, 21300);
    }

    #[test]
    fn test_ehdb_release_at_updated_at_and_upstream_version() {
        let info = plugin_info_json();
        assert_eq!(info.get("version").and_then(Value::as_str), Some("0.1.3"));
        assert_eq!(normalize_to_epoch_seconds("1613911943"), "2021-02-21 12:52:23");
        assert_eq!(normalize_to_epoch_seconds("2021-02-21 12:52:23+00"), "2021-02-21 12:52:23+00");
        let now = current_utc_timestamp();
        assert_eq!(now.len(), 19, "current_utc_timestamp should format as YYYY-MM-DD HH:MM:SS, got: {now}");
        assert_eq!(&now[4..5], "-");
        assert_eq!(&now[10..11], " ");
    }
}
