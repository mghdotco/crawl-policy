//! Registry of major search, AI-search (GEO/AEO), AI-training, and assistant crawlers.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BotCategory {
    Search,
    AiSearch,
    AiTraining,
    AiAssistant,
}

impl BotCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            BotCategory::Search => "search",
            BotCategory::AiSearch => "ai-search",
            BotCategory::AiTraining => "ai-training",
            BotCategory::AiAssistant => "ai-assistant",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct BotSpec {
    pub token: &'static str,
    pub display_name: &'static str,
    pub operator: &'static str,
    pub category: BotCategory,
    pub honors_crawl_delay: bool,
    pub notes: &'static str,
}

/// Curated registry of 16 high-impact search and AI crawlers.
pub const KNOWN_BOTS: &[BotSpec] = &[
    BotSpec {
        token: "Googlebot",
        display_name: "Googlebot",
        operator: "Google",
        category: BotCategory::Search,
        honors_crawl_delay: false,
        notes: "Primary Google Search crawler; ignores Crawl-delay.",
    },
    BotSpec {
        token: "Bingbot",
        display_name: "Bingbot",
        operator: "Microsoft",
        category: BotCategory::Search,
        honors_crawl_delay: true,
        notes: "Primary Bing Search crawler; supports Crawl-delay.",
    },
    BotSpec {
        token: "Applebot",
        display_name: "Applebot",
        operator: "Apple",
        category: BotCategory::Search,
        honors_crawl_delay: true,
        notes: "Indexes pages for Siri and Spotlight web results.",
    },
    BotSpec {
        token: "DuckDuckBot",
        display_name: "DuckDuckBot",
        operator: "DuckDuckGo",
        category: BotCategory::Search,
        honors_crawl_delay: true,
        notes: "DuckDuckGo web search crawler.",
    },
    BotSpec {
        token: "OAI-SearchBot",
        display_name: "OAI-SearchBot",
        operator: "OpenAI",
        category: BotCategory::AiSearch,
        honors_crawl_delay: false,
        notes: "Indexes pages for ChatGPT search citations (separate from GPTBot training).",
    },
    BotSpec {
        token: "Claude-SearchBot",
        display_name: "Claude-SearchBot",
        operator: "Anthropic",
        category: BotCategory::AiSearch,
        honors_crawl_delay: false,
        notes: "Indexes pages for Claude search results and citations.",
    },
    BotSpec {
        token: "PerplexityBot",
        display_name: "PerplexityBot",
        operator: "Perplexity",
        category: BotCategory::AiSearch,
        honors_crawl_delay: false,
        notes: "Surfaces and links pages in Perplexity AI answers.",
    },
    BotSpec {
        token: "DuckAssistBot",
        display_name: "DuckAssistBot",
        operator: "DuckDuckGo",
        category: BotCategory::AiSearch,
        honors_crawl_delay: false,
        notes: "Fetches pages for DuckDuckGo AI-assisted answers.",
    },
    BotSpec {
        token: "ChatGPT-User",
        display_name: "ChatGPT-User",
        operator: "OpenAI",
        category: BotCategory::AiAssistant,
        honors_crawl_delay: false,
        notes: "On-demand user-triggered page fetches inside ChatGPT.",
    },
    BotSpec {
        token: "Claude-User",
        display_name: "Claude-User",
        operator: "Anthropic",
        category: BotCategory::AiAssistant,
        honors_crawl_delay: false,
        notes: "On-demand user-triggered fetches inside Claude.",
    },
    BotSpec {
        token: "GPTBot",
        display_name: "GPTBot",
        operator: "OpenAI",
        category: BotCategory::AiTraining,
        honors_crawl_delay: false,
        notes: "OpenAI model training crawler.",
    },
    BotSpec {
        token: "ClaudeBot",
        display_name: "ClaudeBot",
        operator: "Anthropic",
        category: BotCategory::AiTraining,
        honors_crawl_delay: false,
        notes: "Anthropic model training crawler.",
    },
    BotSpec {
        token: "Google-Extended",
        display_name: "Google-Extended",
        operator: "Google",
        category: BotCategory::AiTraining,
        honors_crawl_delay: false,
        notes: "Controls Gemini training and grounding (does not affect Google Search ranking).",
    },
    BotSpec {
        token: "Applebot-Extended",
        display_name: "Applebot-Extended",
        operator: "Apple",
        category: BotCategory::AiTraining,
        honors_crawl_delay: false,
        notes: "Opt-out token for Apple Intelligence foundation model training.",
    },
    BotSpec {
        token: "CCBot",
        display_name: "CCBot",
        operator: "Common Crawl",
        category: BotCategory::AiTraining,
        honors_crawl_delay: true,
        notes: "Common Crawl archival crawler widely used in LLM training datasets.",
    },
    BotSpec {
        token: "Bytespider",
        display_name: "Bytespider",
        operator: "ByteDance",
        category: BotCategory::AiTraining,
        honors_crawl_delay: false,
        notes: "ByteDance AI training and indexing crawler.",
    },
    BotSpec {
        token: "Meta-ExternalAgent",
        display_name: "Meta-ExternalAgent",
        operator: "Meta",
        category: BotCategory::AiTraining,
        honors_crawl_delay: false,
        notes: "Meta crawler for AI training and direct product indexing.",
    },
    BotSpec {
        token: "Amazonbot",
        display_name: "Amazonbot",
        operator: "Amazon",
        category: BotCategory::AiTraining,
        honors_crawl_delay: false,
        notes: "Amazon Alexa and AI services crawler.",
    },
];

pub fn find_bot(token: &str) -> Option<&'static BotSpec> {
    let lower = token.to_ascii_lowercase();
    KNOWN_BOTS.iter().find(|b| {
        let bt = b.token.to_ascii_lowercase();
        bt == lower || lower.contains(&bt)
    })
}
