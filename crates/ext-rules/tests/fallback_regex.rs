//! The 38 real rules that used to be inactive (31 look-around / back-reference, 7 size limit; rule texts from the
//! owner's lists, 2026-11-28), end to end through the index.

use ext_rules::*;

const REAL: [&str; 38] = [
    r####"/^https?:\/\/(?:[a-z]{2}\.)?[0-9a-z]{5,16}\.[a-z]{3,7}\/[a-z](?=[a-z]{0,25}[0-9A-Z])[0-9a-zA-Z]{3,26}\/\d{3,6}(?:[&?][0-9_a-z]=[0-9A-Za-z-]+)*$/$popup,third-party,match-case"####,
    r####"/https?:\/\/[a-z]{2}\.[a-z]{10,15}\.com\/[0-9a-zA-Z]{1,5}\/\d{1,5}\?[a-z]{1,5}=.{700,1200}$/$script,match-case,header=set-cookie:/^GL_UI4=/"####,
    r####"/^(?!.*(mega.co.nz|mega.nz|libs.baidu.com|ilfcdn.li|bytecdntp.com|doodcdn.io|intensedebate.com|vixcloud.co|cdn.plyr.io|rsc.cdn77.org|linkvertise.com|fastly.net|statically.io|sharecast.ws|b-cdn.net|bunnycdn.ru|bootstrapcdn.com|cdn.ampproject.org|cloudflare.com|cdn.staticfile.org|disqus.com|disquscdn.com|dmca.com|ebacdn.com|facebook.net|fastlylb.net|fbcdn.net|fluidplayer.com|fontawesome.com|github.io|google.com|googleapis.com|googletagmanager.com|gstatic.com|jquery.com|jsdelivr.net|jwpcdn.com|jwplatform.com|recaptcha.net|shrink.pe|twitter.com|ulogin.ru|unpkg.com|userapi.com|vidazoo.com|(\/\/|\.)vk\.com|yandex.|yastatic.net|ytimg.com|zencdn.net|player|youtube.com|cackle.me|googleoptimize.com|vuukle.com|chatango.com|twimg.com|google-analytics.com|hcaptcha.com|media-imdb.com|blogger.com|hwcdn.net|instagram.com|wp.com|fastcomments.com|plyr.io|imgsmail.ru|cloudflare.net|rabbitstream.net|ko-fi.com|wsimg.com|sharethis.com|utteranc.es|cloudflareinsights.com|tailwindcss.com|capo6play.com|alicdn.com|(\/\/|\.)x\.com)).*$/$third-party,script,_____,domain=fapfappy.com|onestream.xyz|123movieshd.*|sportsonline.*|dlhd.*|ducumon.click|klto9.com|f2movies.to|xx0day.com|sextb.date|sextb.net|alexsports.site|xxxymovies.com|javhdo.net|daft.sex|tv.puresoul.live|veryfreeporn.com|linkebr.com|bitfly.io|exe.app|gplinks.co|miklpro.com|rexdlfile.com|downloadhub.ink|skidrowcodex.co|adcorto.xyz|cuturl.in|skidrowcodex.net|illink.net|300mbplus.*|shrinkme.in|iir.ai|stfly.me|bolssc.com|aii.sh|oncehelp.com|kshow123.net|dlapk4all.com|putlocker.digital|pimpandhost.com|pornpapa.com|xxxfiles.com|pornone.com|rawdex.net|hiperdex.com|ask4movie.co|animekayo.com|xorgasmo.com|mitly.us|xtits.com|vjav.com|area51deportiva.com|mixdrop.to|allporncomic.com|animepahe.com|gosexpod.com|kropic.com|kaplog.com|homemoviestube.com|zeenite.com|clk.ink|push.bdnewsx.com|uptomega.me|tumanga.net|123unblock.*|shieldmanga.*|ccurl.net|beinmatch.*|movie8k.*|sports24.*|downloadpirate.com|payskip.org|hentaitube.online|link1s.*|exe.app|10convert.com|fc.lc|mypornstarbook.net|strims.*|cpmlink.net|bigtitslust.com|holymanga.net|links.mflixblog.xyz|skidrowreloaded.com|kissanimes.cc|anupama.*|kiryuu.co|forex-trnd.com|userupload.net|freeadultcomix.com|ruvideos.net|srsone.top|otakufr.co|jujmanga.com|amlijatt.in|123movies.*|lewdweb.net|flixtv.club|promo-visits.site|simplyfaucet.xyz|fzmovies.*|tny.so|1mlsbd.com|knaben.ru|streamtape.*|dramacool.*|123movies-hd.online|latestmanga.net|hexupload.net|sukidesuost.info|cocomanga.com|rawkuma.com|erogarga.com|mixdrop.sx|kabegamipuloh.web.app|japscan.ws|bluemediafiles.*|films5k.com|zetporn.com|watchmalcolminthemiddle.com|reddit.tube|outletpic.com|la123movies.com|streamingworld.club|gomo.to|yesmovies.sx|xtits.xxx|y2mate.com|weloma.*|pornvideos4k.com|4kpornmovs.com|up-load.io|insuranceblog.xyz|leaknudes.com|beingtek.com|hentaiblue.com|yifysubtitles.vip|anonymz.com|torrentgalaxy.to|fmoviesto.cc|mixdrop.*|go-stream.site|eztv.unblockedsites.net|crackdj.com|aileen-novel.online|porncomixonline.net|wuxiarealm.com|mangahub.io|dvdplay.*|readcomiconline.li|rawmanga.top|hacamchicac.com|streamadblockplus.com|silverpic.com|apkmody.io|imgsto.com|subdl.com|crackpoint.club|torrentgalaxy.to|javct.net|haho.moe|4anime.gg|sportssoccer.club|extrafreetv.com|1337x.unblockit.cat|yourporngod.com|watchjavonline.com|picyield.com|bluemediafile.*|pornrabbit.com|stream2watch.be|worldstreams.watch|worldstreams.click|milfzr.com|gameshdlive.xyz|gamerarcades.com|asiangaylove.com|yurineko.net|animepahe.ru|0123movie.site|ufcfight.online|biggamez.xyz|trannyteca.com|lilymanga.net|bestporncomix.com|zinchanmanga.com|yaoimangaonline.com|zoechip.cc|zoechip.com|oxy.st|backfirstwo.com|3dporndude.com|thepiratebay.zone|mmsbee24.com|dofusports.xyz|1tamilblasters.*|gaystream.pw|hog.mobi|pahe.me|rawinu.com|nicomanga.com|youtube4kdownloader.com|eztvx.to|bunkr.*|bunkr.ci|bunkr.ph|indiangaysite.com|nativesurge.info|readcomiconline.li|luciferdonghua.in|hawtcelebs.com|file-zz40pd56-embed.com|pubjav.com|game3rb.com|boyfuck.me|mgeko.cc|9tsu.cc|nukibooks.com|porn4fans.com|pastemode.com|playmogo.com|miixdrop.net|flickystream.ru|vidzee.wtf|mahitimanch.in|miiiiixdrop.net|amigosporn.com|vsonic.click|yoloxxx.com"####,
    r####"$script,1p,replace=/^try\{\(function\(\)\{\ntry\{window\["__s[0-9a-f]{8}__"\][\s\S]*?\n\}\)\(\)\}catch\(e\)\{\}\n(?=\/\*! jQuery)//,domain=clksz.com|srnky.com"####,
    r####"/^https?:\/\/[a-z]{8,15}\.com?\/(?=[0-9a-zA-Z]*%)(?=[%a-zA-Z]*\d)(?=[%0-9a-z]*[A-Z])[%0-9a-zA-Z]{170,}$/$script,3p,match-case,from=~edu|~gov,to=co|com"####,
    r####"/^https?:\/\/(?:[a-z]{2}\.)?[0-9a-z]{7,16}\.com\/[a-z](?=[a-z]{0,25}[0-9A-Z])[0-9a-zA-Z]{3,26}\/\d{3,6}(?:[?&][_a-z0-9]+=[-0-9a-zA-Z]+)*$/$frame,xhr,popup,3p,match-case,to=com"####,
    r####"/^https?:\/\/(?:[a-z]{2}\.)?[0-9a-z]{7,16}\.website\/[a-z](?=[a-z]{0,25}[0-9A-Z])[0-9a-zA-Z]{3,26}\/\d{3,6}(?:[?&][_a-z0-9]+=[-0-9a-zA-Z]+)*$/$frame,xhr,popup,3p,match-case,to=website"####,
    r####"/^https?:\/\/(?:[a-z]{2}|[a-z]{5,7})?\.?[a-z]{7,14}\.com\/[a-z](?=[a-z]*[0-9A-Z])[0-9A-Za-z]{10,16}\/[A-Za-z]{4,5}(?:\?|$)/$script,xhr,3p,match-case,to=com"####,
    r####"/^https:\/\/(?:[0-9a-z]+\.){1,2}cyou\/i(?=[a-z]*[0-9A-Z])[0-9A-Za-z]{10,27}\/[A-Za-z]{5}\?$/$popup,3p,match-case"####,
    r####"/^https?:\/\/(?=[a-z]{0,10}\d)[0-9a-z]{11}\.[-0-9a-z]{6,}\.com\/(?=[a-z]*[0-9A-Z])[0-9a-zA-Z]{5,8}\.js$/$script,1p,strict3p,match-case,to=com"####,
    r####"newsbreak24.de##^script:has-text(===):has-text(/[\w\W]{14000}/)"####,
    r####"/^https?:\/\/[-a-z]{5,13}\.[a-z]{3,}\/[0-9a-z]{1,20}\?(?=[A-Za-z]{0,21}\d?)(?=[0-9a-z]{0,21}[A-Z])[0-9A-Za-z]{15,24}=(?=[%a-z]*[0-9A-Z])[%0-9A-Za-z]{35,2000}$/$xhr,3p,match-case,method=get,header=via:/^2\.\d (apache|tomcat|nginx)$/,to=~com|~dev|~net|~org|~edu|~gov|~tv"####,
    r####"/^https?:\/\/[-a-z]{5,13}\.[a-z]{3,}\/[0-9a-z]{1,20}\?(?=[A-Za-z]{0,21}\d?)(?=[0-9a-z]{0,21}[A-Z])[0-9A-Za-z]{15,24}=(?=[%a-z]*[0-9A-Z])[%0-9A-Za-z]{35,2000}$/$xhr,3p,match-case,method=get,header=Via:/^2\.\d (apache|tomcat|nginx)$/,to=~com|~dev|~net|~org|~edu|~gov|~tv"####,
    r####"/^https?:\/\/[a-z]{7,}\.co\/(?=[\/a-zA-Z]*[+0-9])(?=[+\/0-9a-z]*[A-Z])[+\/0-9a-zA-Z]{140,400}$/$image,3p,match-case,from=~edu|~gov,to=co"####,
    r####"/^https?:\/\/[a-z]{7,}\.co\/(?=[\/a-zA-Z]*[+0-9])(?=[+\/0-9a-z]*[A-Z])[+\/0-9a-zA-Z]{400,1000}$/$frame,3p,match-case,from=~edu|~gov,to=co,header=x-amz-cf-pop"####,
    r####"/^https?:\/\/[a-z]{7,}\.com\/(?=[\/a-zA-Z]*[+0-9])(?=[+\/0-9a-z]*[A-Z])[+\/0-9a-zA-Z]{140,400}$/$image,3p,match-case,from=~edu|~gov,to=com"####,
    r####"/^https?:\/\/[a-z]{7,}\.com\/(?=[\/a-zA-Z]*[+0-9])(?=[+\/0-9a-z]*[A-Z])[+\/0-9a-zA-Z]{400,1000}$/$frame,3p,match-case,from=~edu|~gov,to=com,header=x-amz-cf-pop"####,
    r####"/^https?:\/\/[a-z0-9]+\.cloudfront\.net\/(?=[\/a-zA-Z]*[+0-9])(?=[+\/0-9a-z]*[A-Z])[-+\/0-9a-zA-Z]{140,400}$/$script,3p,match-case,header=x-amz-cf-pop,from=~edu|~gov,to=cloudfront.net"####,
    r####"dnevnik.hr,neowin.net,newatlas.com,razzball.com##^script:has-text(/^\(async\(\)=>\{function.{1,200}\.head.{1,100}\.bind.{1,900}location\.href.{1,100}\}\)\(\);$/)"####,
    r####"||tokopedia.com/graphql/InspirationCarousel$xhr,replace=/\{"id":\d{9,11}(?:(?!"ads":\{"id":"").)+?"ads":\{"id":"\d+".+?"__typename":"ProductCarouselV2"\},?//g"####,
    r####"||tokopedia.com/graphql/InspirationalCarousel$xhr,replace=/\{"category_id"(?:(?!"ads":\{"id":"").)+?"ads":\{"id":"\d+".+?"__typename":"ProductCarouselV2"\},?//g"####,
    r####"||tokopedia.com/graphql/productRecommendation$xhr,replace=/\{"id":\d{9,11}(?:(?!"isTopads":false).)+?"isTopads":true.+?"__typename":"recommendationItem"\},//g"####,
    r####"||tokopedia.com/graphql/productRecommendation$xhr,replace=/,\{"id":\d{9,11}(?:(?!"isTopads":false).)+?"isTopads":true(?:(?!"__typename":"recommendationItem").)+?"__typename":"recommendationItem"\}(?=\])//"####,
    r####"||tokopedia.com/graphql/RecomWidget$xhr,replace=/\{"(?:productS|s)lashedPrice"(?:(?!"isTopads":false).)+?"isTopads":true.+?"__typename":"recommendationItem"\},?//g"####,
    r####"||tokopedia.com/graphql/ProductRecommendationQuery$xhr,replace=/\{"appUrl"(?:(?!"isTopads":false).)+?"isTopads":true.+?"__typename":"recommendationItem"\},?//g"####,
    r####"||wiki.yjsnpi.nu/comments/$script,replace=/(;\}\}function [A-Za-z]+\([A-Za-z]?\)\{const [a-z]+=[A-Z]\,(?:const )?[a-z]+=[A-Z]).{500\,2000}\]\(\);\}\}/\$1}/"####,
    r####"||wiki.yjsnpi.nu/comments/$script,replace=/(\);\}\}function [A-Za-z]+\([A-Za-z]?\)\{const [a-z]+=[A-Z]\,(?:const )?[a-z]+=[A-Z]).{500\,2000}\]\(\)\)\);\}/\$1}/"####,
    r####"||link.theplatform.com/s/*/media/*=m3u&*_webdesktop_vod*$xhr,domain=foxsports.com,removeparam=/^((?!formats|profile).)*$/"####,
    r####"||link.theplatform.com/s/*/media*=rotten_tomatoes_video$xhr,removeparam=/^((?!SMIL|formats).)*$/"####,
    r####"/^https:\/\/[0-9a-z]{3,}\.[-a-z]{10,}\.(?:li[fv]e|top|xyz)\/[a-z]{8}\/(?:article\d{4}\.doc)?\?utm_campaign=\w{40,}/$doc,match-case,to=life|live|top|xyz"####,
    r####"/^https:\/\/(?:www\d\.)?[-a-z]{6,}\.(?:club|com|info|net|org)\/(?=[-_a-zA-Z]{0,42}\d)(?=[-_0-9a-z]{0,42}[A-Z])[-_0-9a-zA-Z]{43}\/\?cid=[-_0-9a-zA-Z]{10,36}(?:&qs\d=\S+)?&(?:s|pub)id=[-_0-9a-z{}]{1,32}(?:&s=0\.\d+)?(?:#\S+)?$/$doc,match-case,to=club|com|info|net|org"####,
    r####"/^https:\/\/(?:www\d\.)?[-a-z]{6,}\.(?:club|com|info|net|org)\/(?=[-_a-zA-Z]{0,42}\d)(?=[-_0-9a-z]{0,42}[A-Z])[-_0-9a-zA-Z]{43}\/\?(?:pub|s)id=[-_0-9a-z{}]{1,32}(?:&qs\d=\S+)?&cid=[-_0-9a-zA-Z]{10,36}(?:&s=0\.\d+)?(?:#\S+)?$/$doc,match-case,to=club|com|info|net|org"####,
    r####"/^https:\/\/(?:www\d\.)?[-a-z]{6,}\.(?:club|com|info|net|org)\/(?=[-_a-zA-Z]{0,42}\d)(?=[-_0-9a-z]{0,42}[A-Z])[-_0-9a-zA-Z]{43}\/\?clickID=[0-9a-f]{32}&sourceID=\d+$/$doc,match-case,to=club|com|info|net|org"####,
    r####"/\.cloudfront\.net\/(?=[a-z]{0,6}\d)[a-f0-9]{7}\.js$/$script,3p,match-case,to=~d3dvi1l4i1go4x.cloudfront.net"####,
    r####"/^https:\/\/[0-9a-z]{7}\.([0-9a-z]{7})\.top\/[0-9a-z]{7}\?t=\1&cid=[0-9a-z]+/$doc,to=top,match-case"####,
    r####"/^https?:\/\/(?!assets|script|static)(?:[0-9a-z]{10,13}|[0-9a-z]{6})\.[0-9A-Za-z.\-_]+\/(?=[0-9a-z+\/\-]*[A-Z])[0-9A-Za-z+\/\-]{80,106}$/$script,1p,match-case,strict3p"####,
    r####"/^https:\/\/www\.vogue\.com\/[-\w]{120,}$/$script,1p,strict1p,domain=vogue.com"####,
    r####"/^https:\/\/(?:as(?:loader)?|(?:shield)?load(?:er)?)\.([-0-9A-Za-z]+\.[-A-Za-z]{2,16})\/(?:loader\.min|script\/(?:www\.)?\1)\.js$/$script,1p,strict3p,match-case,domain=~edu|~gov"####,
];

/// Indexes (into `REAL`) of the 7 rules whose pattern only exceeded the size limit.
const SIZE_ONLY: [usize; 7] = [1, 10, 18, 25, 26, 29, 36];

fn rule(raw: &str) -> ExtRule {
    let mut r = ExtRule::new(ExtKind::Other, raw);
    r.trusted = true;
    r.list = "L".into();
    r
}

fn build(raws: &[&str]) -> ExtIndex {
    ExtIndex::build(&raws.iter().map(|r| rule(r)).collect::<Vec<_>>())
}

fn replaced(raw: &str, url: &str, rt: ResourceType, src: &str, body: &str) -> String {
    let i = build(&[raw]);
    assert!(matches!(i.state_of(0), Some(RuleState::Active)), "{raw}");
    let req = RequestInfo {
        source_url: Some(src),
        ..RequestInfo::new(url, "GET", rt)
    };
    let h = [("Content-Type", "application/json")];
    let plan = i.response_plan(
        &req,
        &ResponseInfo {
            status: 200,
            headers: &h,
        },
    );
    String::from_utf8(plan.apply_body(body.as_bytes()).into_owned()).unwrap()
}

#[test]
fn all_38_real_rules_are_active_and_engine_is_reported() {
    for (n, raw) in REAL.iter().enumerate() {
        let i = build(&[raw]);
        assert!(
            matches!(i.state_of(0), Some(RuleState::Active)),
            "rule {n}: {:?}",
            i.state_of(0)
        );
        let fb = i.regex_info(0);
        if SIZE_ONLY.contains(&n) {
            assert_eq!(fb, None, "rule {n} is a plain regex after the size retry");
        } else {
            assert_eq!(fb, Some(("backtracking", 0)), "rule {n}");
        }
    }
    assert_eq!(REAL.len() - SIZE_ONLY.len(), 31);
}

#[test]
fn url_rules_block_the_matching_url_only() {
    let page = "https://page.example/";
    let tok = format!("a1A{}", "b".repeat(150));
    let hit = format!("https://abcdefgh.co/{tok}");
    let miss = format!("https://abcdefgh.co/{}", "a".repeat(150));
    let i = build(&[REAL[13]]);
    let d = |u: &str| {
        i.request_decision(&RequestInfo {
            source_url: Some(page),
            ..RequestInfo::new(u, "GET", ResourceType::Image)
        })
    };
    assert!(d(&hit).block.is_some());
    assert!(d(&miss).block.is_none());
    // Back-reference: the second label must repeat in the query.
    let i = build(&[REAL[34]]);
    let d = |u: &str| i.request_decision(&RequestInfo::new(u, "GET", ResourceType::Document));
    assert!(d("https://abcdefg.hijklmn.top/abcdefg?t=hijklmn&cid=abc1")
        .block
        .is_some());
    assert!(d("https://abcdefg.hijklmn.top/abcdefg?t=zzzzzzz&cid=abc1")
        .block
        .is_none());
    // Size-limit pattern: `[-\w]{120,}` as the whole path.
    let i = build(&[REAL[36]]);
    let d = |u: &str| {
        i.request_decision(&RequestInfo {
            source_url: Some("https://www.vogue.com/"),
            ..RequestInfo::new(u, "GET", ResourceType::Script)
        })
    };
    assert!(d(&format!("https://www.vogue.com/{}", "a".repeat(130)))
        .block
        .is_some());
    assert!(d(&format!("https://www.vogue.com/{}", "a".repeat(50)))
        .block
        .is_none());
}

#[test]
fn header_rule_with_size_limit_pattern() {
    lax_time_bound();
    let i = build(&[REAL[1]]);
    let h = [
        ("Content-Type", "text/javascript"),
        ("Set-Cookie", "GL_UI4=1; Path=/"),
    ];
    let plan = |u: &str| {
        i.response_plan(
            &RequestInfo::new(u, "GET", ResourceType::Script),
            &ResponseInfo {
                status: 200,
                headers: &h,
            },
        )
    };
    let long = format!("https://ab.abcdefghij.com/a1/12?q={}", "x".repeat(800));
    assert!(plan(&long).block.is_some());
    assert!(plan("https://ab.abcdefghij.com/a1/12?q=x").block.is_none());
}

#[test]
fn removeparam_theplatform_keeps_formats() {
    // `/^((?!formats|profile).)*$/` removes every parameter that does not name formats or profile.
    let i = build(&[REAL[27]]);
    let req = RequestInfo {
        source_url: Some("https://www.foxsports.com/"),
        ..RequestInfo::new(
            "https://link.theplatform.com/s/x/media/g?fmt=m3u&a=_webdesktop_vod&formats=mpeg&profile=p&junk=1",
            "GET",
            ResourceType::Xhr,
        )
    };
    let d = i.request_decision(&req);
    assert_eq!(
        d.cleaned_url.as_ref().map(|c| c.0.as_str()),
        Some("https://link.theplatform.com/s/x/media/g?formats=mpeg&profile=p")
    );
}

#[test]
fn clksz_replace_lookahead() {
    let raw = REAL[3];
    let hit = "try{(function(){\ntry{window[\"__sabcdef12__\"]=1;\n})()}catch(e){}\n/*! jQuery v3";
    let miss = "try{(function(){\ntry{window[\"__sabcdef12__\"]=1;\n})()}catch(e){}\nvar x;";
    let u = "https://clksz.com/a.js";
    assert_eq!(
        replaced(raw, u, ResourceType::Script, "https://clksz.com/", hit),
        "/*! jQuery v3"
    );
    assert_eq!(
        replaced(raw, u, ResourceType::Script, "https://clksz.com/", miss),
        miss
    );
}

#[test]
fn tokopedia_ad_removed_organic_kept() {
    let (src, ct) = ("https://www.tokopedia.com/", ResourceType::Xhr);
    let a = |n: usize, body: &str, u: &str| replaced(REAL[n], u, ct, src, body);
    // InspirationCarousel (rule 19) and InspirationalCarousel (rule 20).
    let carousel = r#"[{"id":123456789,"n":"ad","ads":{"id":"55","__typename":"ProductCarouselV2"},{"id":123456780,"n":"organic","ads":{"id":""},"__typename":"ProductCarouselV2"}]"#;
    let kept =
        r#"[{"id":123456780,"n":"organic","ads":{"id":""},"__typename":"ProductCarouselV2"}]"#;
    assert_eq!(
        a(
            19,
            carousel,
            "https://gql.tokopedia.com/graphql/InspirationCarousel"
        ),
        kept
    );
    let cat = carousel.replace(r#"{"id":123456789"#, r#"{"category_id":"9""#);
    assert_eq!(
        a(
            20,
            &cat,
            "https://gql.tokopedia.com/graphql/InspirationalCarousel"
        ),
        kept
    );
    // productRecommendation (rules 21, 22), RecomWidget (23), ProductRecommendationQuery (24).
    let ad = r#"{"id":123456789,"isTopads":true,"x":1,"__typename":"recommendationItem"}"#;
    let organic = r#"{"id":123456780,"isTopads":false,"__typename":"recommendationItem"}"#;
    let u = "https://gql.tokopedia.com/graphql/productRecommendation";
    assert_eq!(
        a(21, &format!("[{ad},{organic}]"), u),
        format!("[{organic}]")
    );
    assert_eq!(
        a(22, &format!("[{organic},{ad}]"), u),
        format!("[{organic}]")
    );
    let slashed = r#"{"slashedPrice":"1","isTopads":true,"__typename":"recommendationItem"}"#;
    let u = "https://gql.tokopedia.com/graphql/RecomWidget";
    assert_eq!(
        a(23, &format!("[{slashed},{organic}]"), u),
        format!("[{organic}]")
    );
    let app = r#"{"appUrl":"x","isTopads":true,"__typename":"recommendationItem"}"#;
    let u = "https://gql.tokopedia.com/graphql/ProductRecommendationQuery";
    assert_eq!(
        a(24, &format!("[{app},{organic}]"), u),
        format!("[{organic}]")
    );
    // Nothing to remove: untouched.
    assert_eq!(
        a(
            21,
            &format!("[{organic}]"),
            "https://gql.tokopedia.com/graphql/productRecommendation"
        ),
        format!("[{organic}]")
    );
}

#[test]
fn yjsnpi_escaped_dollar_is_group_one() {
    lax_time_bound();
    let pad = "x".repeat(600);
    let one = [";}}function abc(d){const e=A,f=B", &pad, "]();}}"].concat();
    let two = [");}}function abc(d){const e=A,f=B", &pad, "]()));}"].concat();
    let u = "https://wiki.yjsnpi.nu/comments/a.js";
    let src = "https://wiki.yjsnpi.nu/";
    assert_eq!(
        replaced(REAL[25], u, ResourceType::Script, src, &one),
        ";}}function abc(d){const e=A,f=B}"
    );
    assert_eq!(
        replaced(REAL[26], u, ResourceType::Script, src, &two),
        ");}}function abc(d){const e=A,f=B}"
    );
}

#[test]
fn soundcloud_escaped_dollar_is_group_one() {
    // The one rule that was active and changes: `\$1` was inserted as the text `$1`, now it is the
    // captured letter.
    let raw = r#"||sndcdn.com/assets/*.js^$script,domain=soundcloud.com,replace=/\{[a-z]\(\d+\)\.shouldBlockScrubbing\(\)\?([a-z])\(window\.document\)/{false?\$1(window.document)/"#;
    let body = "x{a(12).shouldBlockScrubbing()?q(window.document)y";
    assert_eq!(
        replaced(
            raw,
            "https://a-v2.sndcdn.com/assets/x.js",
            ResourceType::Script,
            "https://soundcloud.com/",
            body
        ),
        "x{false?q(window.document)y"
    );
}

#[test]
fn named_group_template() {
    let raw = r#"||a.example^$script,replace=/(?<k>foo)bar/[$<k>]/"#;
    assert_eq!(
        replaced(
            raw,
            "https://a.example/x.js",
            ResourceType::Script,
            "https://a.example/",
            "foobar"
        ),
        "[foo]"
    );
}

#[test]
fn step_limit_trips_are_counted_drained_and_fail_closed() {
    // Exponential back-reference pattern: given up at the step limit, so the rule does not block.
    let raw = r"/^https?:\/\/[a-z]+\.example\/(a|a)+\1b/$script";
    let i = build(&[raw]);
    assert_eq!(i.regex_info(0), Some(("backtracking", 0)));
    let url = format!("https://x.example/{}cb", "a".repeat(30));
    let d = i.request_decision(&RequestInfo::new(&url, "GET", ResourceType::Script));
    assert!(d.block.is_none(), "fails closed");
    assert_eq!(i.regex_info(0), Some(("backtracking", 1)));
    assert_eq!(
        i.drain_regex_trips(),
        vec![(raw.to_string(), "L".to_string(), 1)]
    );
    assert!(i.drain_regex_trips().is_empty(), "reported once");
    // The total in the rule list keeps counting.
    let _ = i.request_decision(&RequestInfo::new(&url, "GET", ResourceType::Script));
    assert_eq!(i.regex_info(0), Some(("backtracking", 2)));
    assert_eq!(i.drain_regex_trips().len(), 1);
    // A URL the prefilter rejects costs nothing and trips nothing.
    let _ = i.request_decision(&RequestInfo::new(
        "https://x.example/zzz",
        "GET",
        ResourceType::Script,
    ));
    assert!(i.drain_regex_trips().is_empty());
}

/// A first compile of a big pattern in an unoptimised build outlasts the 50 ms a request gets.
fn lax_time_bound() {
    ext_rules::set_time_bound(std::time::Duration::from_secs(60));
}
