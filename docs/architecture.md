# Bintra: Master Architecture for Executable Programs
## الهندسة العكسية الدلالية للبرمجيات والملفات التنفيذية (Binary Reverse Engineering)

---

## 1. الرؤية الهندسية: نقلة الـ Continuous Semantics إلى عالم البرامج

تهدف هذه النسخة المطورة من شوكة **`Bintra`** إلى سد الفجوات التاريخية في أدوات الهندسة العكسية الكلاسيكية (مثل Ghidra و Hopper و IDA Pro و Bintra Base) عند التعامل مع **البرامج والملفات التنفيذية المجمعة (Compiled Executables: PE, ELF, Mach-O)**.

### 1.1 المعضلة الكلاسيكية في تفكيك البرمجيات
تعتمد أدوات الهندسة العكسية التقليدية على التحليل الرمزي الصارم (Strict Symbolic Analysis) ومطابقة البايتات الحرفية. هذا النموذج ينهار تماماً أمام:
1. **التعمية المتقدمة (Code Obfuscation):** كـ Control Flow Flattening، والقفزات الوهمية، والشروط الصماء (Opaque Predicates)، وحماية VMProtect.
2. **اختلاف المعماريات والمترجمات (Cross-Architecture Gap):** نفس الدالة المكتوبة بـ C++ تعطي شفرة تجميع (Assembly) مختلفة جذرياً عند تجميعها لـ x86-64 مقابل ARM64 أو بمستويات تحسين `-O0` مقابل `-O3`.
3. **هشاشة الترقيع الثنائي (Fragile Binary Patching):** تعديل بايتات الآلة يدوياً يؤدي لفساد الـ Stack وانهيار الـ Alignment وكسر فحوصات السلامة المشفرة.
4. **البرمجيات الهجينة الحديثة (Modern Hybrid Binaries):** دمج كود C++/Rust مع محركات ذكاء اصطناعي مدمجة في نفس الملف التنفيذي (تطبيقات سطح المكتب، محركات المحاكاة، برامج الحماية، أدوات الوسائط).

### 1.2 الحل: هندسة البرمجيات في الفضاء الدلالي المستمر (Continuous Semantic Space)
مستلهمين من ورقة MIT CSAIL (نوفمبر 2026: *Weight-Space Programming*)، نقوم بتحويل **تعليمات كود الآلة (Assembly Instructions) ومسارات تدفق التنفيذ (Control Flow Paths) إلى فضاء متجهات مستمر**:
* البرنامج ليس مجرد سلسلة بايتات؛ إنه **دالة تحويل حالات (State Transition Function)**.
* بدلاً من مقارنة البايتات السطحية، نقارن ونحلل ونرقع **المتجه الدلالي الحقيقي للبرنامج (Semantic Embedding)**.

---

## 2. معمارية محرك البرمجيات في Bintra

<p align="center">
  <img src="../assets/hero.jpg" alt="Bintra Cognitive Architecture and Binary Flow" width="95%">
  <br>
  <em>الشكل 1: التدفق الإدراكي لـ Bintra — انتقال كتل كود الآلة التنفيذية عبر النواة العصبية الإدراكية إلى فضاء المتجهات المستمر لكسر التعمية والمطابقة عبر المعماريات.</em>
</p>

```mermaid
graph TD
    subgraph InputBinary["الملف التنفيذي الهدف (PE .exe/.dll / ELF / Mach-O)"]
        B1["Native Machine Code (.text section)"]
        B2["Embedded Logic / Hybrid Assets (.rsrc / .rodata)"]
    end

    subgraph ClassicalSymbolic["طبقة التحليل الرمزي الكلاسيكية"]
        R1["Ghidra / Objdump Disassembler & High P-Code"]
        R2["Static PE Metadata & Imports/Exports"]
        R3["Win32 Native ETW / VAD / MiniDump Telemetry"]
    end

    subgraph NeuralBinaryCore["محرك Bintra للبرمجيات التنفيذية"]
        N1["Continuous Deobfuscator: كسر التعمية الرياضية وتسطيح التحكم"]
        N2["Semantic Function Matcher: مطابقة الدوال عبر المعماريات"]
        N3["Surgical Binary Patcher: ترقيع البايتات الموجه بالهدف وبحدود رياضية"]
        N4["Hybrid Binary Dissector: استخراج وتفكيك المنطق المدمج"]
    end

    subgraph VerifiedOutput["المخرجات المعتمدة"]
        O1["Deobfuscated Clean Assembly / High-Pcode"]
        O2["Cross-Platform Equivalence Map"]
        O3["Patched Binary with Guaranteed Stack Stability"]
    end

    InputBinary --> ClassicalSymbolic
    InputBinary --> NeuralBinaryCore
    ClassicalSymbolic <--> NeuralBinaryCore
    NeuralBinaryCore --> VerifiedOutput
```

---

## 3. تفاصيل محركات البرنامج وعقود أدوات الـ MCP الرئيسية (ضمن 51 أداة مسجلة مع موارد وقوالب MCP)

### أداة 1: `bintra_deobfuscate_binary` (مفكك التعمية الدلالي المستمر)
* **المشكلة:** تقنيات التعمية تقوم بتسطيح تدفق التحكم (Control Flow Flattening) وتحويل الدالة إلى حلقة `switch-case` عملاقة مع مئات المتغيرات الوهمية، مما يعطل المفككات التقليدية تماماً.
* **آلية العمل الدلالية:**
  1. استخراج الرسم البياني لتدفق التحكم (Control Flow Graph - CFG).
  2. تمثيل كل كتلة أساسية (Basic Block) كمتجه حالة ديناميكي (State Vector):
     $$\vec{v}_{bb} = \phi(\text{Inputs}, \text{Registers}, \text{SideEffects})$$
  3. اكتشاف الشروط الصماء الجبرية وحلقات تسطيح التحكم ضمن نافذة موضعية ($\le 1024$ بايت) مع رفض المقاطع ذات الإنتروبيا المرتفعة.
  4. إعادة بناء CFG نظيف وقابل للتمرير إلى خطوات التحليل اللاحقة.

### أداة 2: `bintra_match_functions` و `bintra_match_pcode` (مطابق الدوال عبر المنصات)
* **المشكلة:** مطابقة الدوال بين إصدارين مختلفين لبرنامج أو بين نسختي x86 و ARM تفشل عند تغير المترجم أو البايتات.
* **آلية العمل الدلالية:**
  1. توليد بصمة سلوكية في وضع البايتات المنفرد (`SemanticFunctionMatcher`: متجه مدرج إحصائي 16-D مع قيد `scale_ratio >= 0.60`) أو بصمة دلالية مستمرة 64-D من `High P-Code` عبر `ghidra_pcode_vectorizer.py`.
  2. حساب تشابه جيب التمام (Cosine Similarity) في الفضاء المتجهي:
     $$\text{Sim}(f_{x86}, f_{ARM}) = \frac{E(f_{x86}) \cdot E(f_{ARM})}{\|E(f_{x86})\|_2 \|E(f_{ARM})\|_2}$$
  3. مقارنة النتائج بعتبة المطابقة المعتمدة في P-Code (`MATCH_THRESHOLD = 0.90`) مع فصل التشابه الإحصائي المحدود (`0.80 - 0.89`) في الطور المستقل.

### أداة 3: `bintra_patch_binary` (مرقع البرمجيات الجراحي المحكوم)
* **المشكلة:** الترقيع اليدوي للبرامج (مثل استبدال تعليمات القفز أو تعطيل شروط معينة) يكسر توازن المكدس (Stack Alignment) أو يسبب انهيار البرنامج في مسارات أخرى.
* **آلية العمل الدلالية:**
  1. صياغة التعديل المطلوب مع فرض الكتابة في ملف إخراج منفصل داخل مساحة العمل (`Target Immutability` عبر `PathIdentity`).
  2. التحقق من توازن إطار المكدس ($\Delta RSP / RBP = 0$) وحدود التعليمات (الحس العميق).
  3. إعادة حساب قيم الـ RVA والإزاحات النسبية وفق أقسام PE الفعلية.
  4. إعادة حساب حقل `CheckSum` في ترويسة PE بمطابقة خوارزمية `CheckSumMappedFile`.

### أداة 4: `bintra_scan_hybrid` (محلل البرمجيات الهجينة)
* **المشكلة:** التطبيقات الحديثة (برامج التصميم، برامج الحماية، محركات المحاكاة، أدوات الوسائط) تخزن جزءاً كبيراً من منطقها التشغيلي داخل مصفوفات وأوزان مدفونة داخل أقسام `.rsrc` أو `.rodata` أو ملفات مكتبات مضمنة.
* **آلية العمل الدلالية:**
  1. مسح مقاطع الملف التنفيذي بحثاً عن التواقيع الثنائية للمحركات المدمجة (ONNX, TFLite, DirectML, WinML, GGUF, Safetensors, TensorRT, CoreML) وحساب إنتروبيا شانون للأقسام.
  2. استخراج روابط البيانات والواردات بين كود الآلة الأصلي ونقاط استدعاء الاستدلال المدمج.
  3. تقديم تقرير منظم بالنتائج عبر الحواس العشر وفحص التواقيع.

### أداة 5: `bintra_sensory_audit` (القشرة الحسية المجازية العشر - The 10 Metaphorical Senses)
* **المشكلة:** تحليل البرامج والملفات التنفيذية يعاني من الانعزال المعرفي؛ حيث تعمل كل أداة بمعزل عن الأخرى (أداة تفحص الرقع، وأخرى تفحص الترويسات، وثالثة تفحص الأمان).
* **آلية العمل الدلالية:**
  توحيد التقييم السيبراني للبرمجيات التنفيذية والأصول الهجينة عبر 10 حواس مجازية متكاملة:
  1. **البصر التحليلي (Analytical Vision):** فحص ترويسة PE32+ وخريطة المقاطع والأبعاد الطيفية.
  2. **السمع الزمني (Temporal Hearing):** تتبع مسارات الانتقال الزمني وكثافة قفزات التحكم.
  3. **اللمس النشط (Active Touch):** تنفيذ الرقع الجراحية في بايتات الآلة والأوزان بحدود ليبشيتز.
  4. **الشم الاستكشافي (Exploratory Smell):** استنشاق الشروط الصماء (Opaque Predicates)، وتوقيعات المحركات المدمجة، وإنتروبيا المقاطع.
  5. **الذوق التمييزي (Discriminative Taste):** التمييز الحاد بين تعليمات الآلة الحقيقية والضوضاء، وفك ترميز بادئات REX.
  6. **الحس العميق (Deep Proprioception):** الإدراك الذاتي لتوازن إطار المكدس (Stack Frame Balance) وحدود التعليمات.
  7. **حس المكان (Spatial Sense):** التحويل المكاني الدقيق بين العناوين الافتراضية وإزاحات الملف (RVA <-> Offset).
  8. **التوازن الدهليزي (Vestibular Balance):** استقرار النظام وحساب Checksum للـ PE وضمان عدم خروج التعديلات عن عتبات الأمان.
  9. **الألم المجازي (Metaphorical Pain / Nociception):** منعكس الحماية التلقائي الذي يمنع بتر الملفات وتجاوز حماية DEP وكسر المكدس.
  10. **الإحساس بالإيقاع (Sense of Rhythm):** قياس انتظام دقات موزع التحكم (Dispatcher Cadence) ورصد تسطيح التدفق.

### أداة 6: `bintra_wsp_audit` و `bintra_patch_weights` (تدقيق الأمان للأوزان المدمجة وجراحة الأعمدة الانتقائية)
* **المشكلة:** وجود أبواب خلفية (Backdoors/Trojans) أو مسارات قرار تكرارية معيبة داخل المصفوفات والأوزان المدمجة دون إمكانية إعادة التدريب.
* **آلية العمل الدلالية:**
  1. **التدقيق الأمني بدون تشغيل (Auditing Without Evaluation):** مسح الأوزان الخام مباشرة لكشف عصبونات التحفيز الخبيثة (Trigger Neurons بقيم z-score تتجاوز 4.5σ).
  2. **جراحة الأعمدة الانتقائية (`column_direction_subtract`):** استئصال اتجاهات الحلقات العالقة من عدد محدود جداً من الأعمدة (مثل 64 عموداً من 4096، أي 1.56% من المعاملات) دون المساس باستقرار باقي المصفوفة.
  3. **تحليل الرتبة الفعالة وتركيب الدارات عبر الطبقات:** حساب الرتبة الفعالة لشانون (Roy-Vetterli Effective Rank) لتحديد التنوع الطيفي للمصفوفات.

### أداة 7: `bintra_match_pcode` و `bintra_deobfuscate_pcode` و `bintra_ghidra_live_bridge` (التكامل التكافلي مع Ghidra)
* **المشكلة:** انفصال محرك Ghidra الرمزي عن فضاء المتجهات المستمر، وتوقف Decompiler أمام التعمية التكرارية (CFF).
* **آلية العمل الدلالية:**
  1. **تحويل الـ High P-Code إلى فضاء متجهات مستمر (`PcodeVectorizer`):** تصنيف عمليات P-code إلى 12 فئة دلالية وحساب مصفوفة الانتقال ورتبة شانون الطيفية، لإنتاج متجه دلالي 64-D موحد يُقيم وفق عتبة `MATCH_THRESHOLD = 0.90`.
  2. **فك التعمية التمهيدي الموجه لـ Decompiler (`PcodeDeobfuscator`):** كشف المسندات الصماء الجبرية على مستوى لغة P-code واختزال القفزات الميتة قبل بناء شجرة الـ AST.
  3. **جسر Ghidra المحلي الموثق (`GhidraLiveBridgeServer` و `BintraLiveBridgeService.py`):** خادم HTTP JSON-RPC 2.0 متعدد الخيوط (`ThreadingMixIn`) على `127.0.0.1:41718` يعمل بنمط الطابور والاستطلاع (`1.0s` polling) مع توثيق إلزامي (`AUTH_REQUIRED`) وصلاحية `cap.tempdir.marker.write` لحقن ملاحظات VAD وهياكل C وعلامات Crash RCA داخل قاعدة بيانات Ghidra بأمان.

### أداة 8: `bintra_triage_binary` و `BinaryTriageOrchestrator` (محرك الفرز الموحد ورسم الأدلة البياني السببي)
* **المشكلة:** معاناة المحلل أو الوكيل الذكي من التشتت التحليلي واستهلاك استدعاءات متكررة غير مترابطة لفحص ملف تنفيذي واحد (فحص PE، استخراج RTTI، فحص التوقيعات، فحص التعتيم، الحواس العشر، حشو الملفات/Overlays، تحليل الانهيار، ثم تشريح Ghidra).
* **آلية العمل المعمارية الموحدة (`src/analysis_orchestrator.py`):**
  1. **مسار عمل موحد عابر للواجهات:** يجمع مراحل الفحص المتكاملة (فحص PE، التشريح العميق `.pdata`/RTTI/PDB، التحقق من Authenticode، كشف التعمية، القشرة الحسية العشر، فحص نماذج الذكاء الاصطناعي المدمجة، وفحص slack/overlay مع ربط Crash RCA و Ghidra اختيارياً) في خط أنابيب واحد تحت حراسة `ExecutionGuard` الصارمة، متاح بالتساوي عبر سطر الأوامر (`bintra triage`) وخادم MCP (`bintra_triage_binary`).
  2. **التحقق المشفر من مصدر الأدلة (Provenance Verification):** فحص هوية ملفات تصدير Ghidra ومطابقة تجزئة SHA-256 أو اسم البرنامج مع الملف التنفيذي المستهدف مع عزل التقارير غير الموثقة (`PROVENANCE_HASH_MISMATCH` / `UNVERIFIED_PROVENANCE_QUARANTINED`) لمنع ربط أدلة من ملفات غريبة في رسم العلاقات.
  3. **الفصل الإبستمولوجي الصارم في المخرجات:** تصنيف النتائج إلى "حقائق قطعية مشاهدة" (Observed Facts)، و"مؤشرات استدلالية ظنية" (Heuristic Indicators)، و"خطوات تحقيقية موصى بها" (Recommended Next Steps).
  4. **رسم الأدلة البياني السببي (Evidence Graph):** ربط أبعاد التحليل (PE Forensics, Authenticode Trust, Obfuscation Signals, Sensory/Embedded AI, Slack/Overlays, Crash Events, Ghidra Topologies) بعلاقات سببية واضحة مع تحديد مصدر الدليل (`evidence_source`)، ومستوى التحقق (`verification_level`)، والدلالة المعنوية للعلاقة (`relation_semantic`)، ودرجة الثقة المعايرة (`epistemic_confidence`).
  5. **اكتمال ثالوث MCP الحديث (SOTA MCP Triad):** تقديم 51 أداة موسومة بـ `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`) بينها `bintra_ghidra_similar_functions` و `bintra_profile_process` و `bintra_inspect_slack_space` و `bintra_list_capabilities` (مع `outputSchema`)، مع 4 موارد حية (`resources/list`, `resources/read`)، و 5 قوالب توجيه لسير العمل (`prompts/list`, `prompts/get`: `triage_pe_binary`, `root_cause_crash`, `audit_windows_host`, `diff_binary_versions`, `audit_neural_weights`)، ودعم الترقيم عبر `cursor`/`nextCursor` والتفاوض على إصدارات البروتوكول وإرجاع `structuredContent`.

> للاطلاع على منظومة القياس الحي وفحص الذاكرة (`bintra_vad_inspect`, `bintra_memory_scan`, `bintra_pointer_scan`, `bintra_struct_dissect`, `bintra_crash_rca`, `bintra_etw_capture`, `bintra_profile_process`, `bintra_cpython_memory_forensics`) ومنظومة أدوات استخبارات ويندوز والتشخيص الكاملة (ضمن منظومة الـ 51 أداة في MCP)، راجع [`RUNTIME_TELEMETRY_AND_CRASH_ANALYSIS.md`](RUNTIME_TELEMETRY_AND_CRASH_ANALYSIS.md).

---

## 4. المقارنة المعيارية: أدوات الهندسة العكسية التقليدية مقابل Bintra

| وجه المقارنة | الأدوات الرمزية التقليدية (Traditional RE Tools) | Bintra (المحرك الدلالي المستمر) |
| :--- | :--- | :--- |
| **طبيعة التحليل** | رمزي حرفي سطحي (Syntactic / Opcodes). | دلالي مستمر قائم على فضاء السلوك (Semantic Latent Space). |
| **مقاومة التعمية (Obfuscation)** | تتعطل أو تنهار أمام Flattening و Opaque Predicates. | تختزل التعمية تلقائياً بمطابقة تغيرات الحالة الصافية وإلغاء المسارات الميتة. |
| **مطابقة الدوال عبر المعماريات** | تتأثر بتغير المترجم أو المعمارية. | مطابقة متجهية عبر المعماريات (64-D High P-Code عند عتبة `MATCH_THRESHOLD = 0.90`). |
| **أمان الترقيع الثنائي (Patching)** | ترقيع يدوي معرض لكسر الـ Stack والـ Alignment. | ترقيع مقيد بعزل المخرجات وحساب PE Checksum والتحقق من توازن المكدس. |
| **البرمجيات الهجينة (Hybrid Apps)** | تهمل المنطق المدمج وتعامله ككتلة بيانات غامضة (Raw Blob). | تفكك الرابط بين كود الآلة وأصول الاستدلال المدمجة وتدقق الأوزان. |

---

## 5. ركائز منظومة البرمجيات التنفيذية في Bintra

1. **مواصفة المهارة الرئيسية والمهارات التخصصية:** اعتماد [`SKILL.md`](../skills/bintra/SKILL.md) كموجه موحد يغطي تحليل PE وواجهات ويندوز والقياس الحي.
2. **محرك البايثون التنفيذي:** تزويد [`binary_neural_engine.py`](../src/binary_neural_engine.py) و[`bintra_engine.py`](../src/bintra_engine.py) بقدرات فحص الملفات التنفيذية، وكشف الشروط الصماء، والترقيع الجراحي، وتحليل الأوزان الهجينة.
3. **التحقق التلقائي العابر للمنصات:** التحقق من المحركات عبر حزمة اختبارات شاملة (`528` اختباراً عبر `43` ملفاً ضمن غطاء `440+` اختباراً على ويندوز ولينكس).

---

## 6. إطار الحواس المجازية العشر (Cybernetic Program Perception)

توحّد `Bintra` قنوات التحليل المتعددة عبر **القشرة الحسية السيبرانية (`SensoryCortex`)**، وهي منظومة مستوحاة من الأنظمة العصبية الحسية-الحركية في الكائنات الحية، تترجم العمليات المعقدة في الهندسة العكسية إلى قنوات إدراكية مستمرة:

| الرقم | الحاسة المجازية | المقابل البيولوجي السيبراني | التحقيق التقني في Bintra | القياس والقياس عن بعد (Telemetry) |
|:---:|:---|:---|:---|:---|
| **1** | **البصر التحليلي** (`Analytical Vision`) | الإدراك المكاني الساكن للبنية والتشريح الخارجي. | الفحص العميق لترويسة PE32/PE32+، هندسة المقاطع، آليات الحماية (ASLR, DEP, CFG)، وانحدار القيم المفردة طيفياً. | عدد المقاطع، متجهات الحماية، انحدار طاقة SVD الطيفية. |
| **2** | **السمع الزمني** (`Temporal Hearing`) | الإصغاء التسلسلي للإيقاعات والنبرات عبر الزمن. | تتبع تسلسل انتقال التعليمات عبر الزمن، تطور التنشيط خلال خطوات التنفيذ، وكثافة قفزات التحكم. | خطوات التعليمات المفككة، عدد الانتقالات الزمنية، كثافة الانتقال $\Delta t$. |
| **3** | **اللمس النشط** (`Active Touch`) | الجس اليدوي المباشر والفحص بالضغط والتدخل الفيزيائي. | الترقيع الجراحي للبايتات على القرص، استئصال اتجاهات الأعمدة (`column_direction_subtract`)، واختبار الاضطراب المقيد بحدود ليبشيتز. | العمليات الجراحية المتاحة، دلتا الاضطراب $\| \Delta W \|_F$، حد ليبشيتز. |
| **4** | **الشم الاستكشافي** (`Exploratory Smell`) | رصد الروائح الكيميائية الدقيقة والفيرمونات والآثار الخفية. | استنشاق الشروط الصماء الجبرية (Opaque Predicates)، فحص حاويات الاستدلال العصبي المدمجة (ONNX, DirectML)، وحساب إنتروبيا شانون للبايتات. | الشروط الصماء المكتشفة، أصول الذكاء الاصطناعي المدمجة، إنتروبيا شانون (bits/byte). |
| **5** | **الذوق التمييزي** (`Discriminative Taste`) | التمييز الكيميائي للتذوق بين المغذيات والسموم أو الضوضاء. | التمييز الحاد بين تعليمات الآلة التنفيذية الصحيحة والضوضاء العشوائية، والتحقق من تصفير السجلات عبر بادئات x64 REX، ودلالات P-code. | نسبة الإشارة إلى الضوضاء (SNR)، تصنيف الكود الصالح، رفض الإيجابيات الكاذبة عبر السجلات. |
| **6** | **الحس العميق** (`Deep Proprioception`) | الإدراك الداخلي للتموضع الجسدي وزوايا المفاصل والتوازن الداخلي. | تتبع إطار المكدس عبر حدود التعليمات ($\Delta RSP / RBP$)، واحتساب العمليات المغيرة للمكدس، وتقييم قابلية الجراحة مسبقاً. | الإزاحة التراكمية للمكدس، عدد عمليات تغيير المكدس، محاذاة حدود التعليمات. |
| **7** | **حس المكان** (`Spatial Sense`) | التوجه المكاني، الإسقاط الإحداثي الذهني، والخرائطية. | الإسقاط ثنائي الاتجاه للإحداثيات الافتراضية ($RVA \leftrightarrow \text{File Offset}$)، محاذاة حدود المقاطع، وتقطيع الموترات متعددة الأبعاد. | تفعيل تقطيع الإحداثيات، دقة المطابقة بين RVA وإزاحة الملف. |
| **8** | **التوازن الدهليزي** (`Vestibular Balance`) | التوازن الداخلي للأذن الوسطى، الحفاظ على القوام والاستقرار الحركي. | إعادة حساب Checksum للـ PE لضمان سلامته، تقييد حدود استقرار معيار فروبينيوس (Frobenius norm)، وبوابة التراجع التلقائي (Keep-on-Improvement). | مزامنة Checksum للـ PE، عتبة أمان فروبينيوس، حاجز التراجع الوقائي. |
| **9** | **الألم المجازي** (`Metaphorical Pain / Nociception`) | المنعكس الوقائي السريع تجاه المثيرات الضارة لتفادي تلف الأنسجة. | منعكس الحماية التلقائي الذي يوقف التنفيذ فوراً عند رصد رقع تكسر المكدس، أو تنتهك مقاطع DEP، أو تؤدي لبتر الملفات، أو تعديلات غير قابلة للجراحة. | مؤشر أمان الكتابة الفوقية، التشخيص التحذيري، انطلاق منعكسات الأمان. |
| **10** | **الإحساس بالإيقاع** (`Sense of Rhythm / Chronoception`) | إدراك الإيقاع التوافقي والفواصل الدورية والنبض المتكرر. | قياس انتظام دقات موزع التحكم (Dispatcher Cadence) في شفرات تدفق التحكم المسطح (CFF)، والارتباط الذاتي المتأخر (Lag-4 Autocorrelation) في تدفق البايتات. | مقياس انتظام الموزع، رصد إيقاع CFF، الارتباط الذاتي للبايتات. |

---

## 7. التأصيل الأكاديمي لورقة MIT CSAIL والقدرات الكامنة (Latent Experimental Capabilities)

تستند معمارية Bintra على الأبحاث الرائدة لمختبر الذكاء الاصطناعي في معهد ماساتشوستس للتكنولوجيا (MIT CSAIL):  
*“Sparks of Weight-Space Programming: LLMs can natively read & write neural network weights”*، للباحثين ريكيا تاكيهي، جايدن تيو، أليكس تشانغ، وعمر خطّاب (2 نوفمبر 2026).

إلى جانب الأدوات التشغيلية المعلنة المخصصة للهندسة العكسية للبرمجيات التنفيذية، يحتفظ المشروع بـ **الترسانة الكاملة للقدرات التجريبية الكامنة** كمنصة بحثية متقدمة:

1. **تركيز حقول الاستقبال المكانية (Spatial Receptive Field Concentration - Exp 1):**  
   يقوم `WeightSecurityAuditor.audit_weights_without_evaluation` بقراءة توزيعات أوزان الطبقة الأولى عبر قنوات الدخل لتحديد نطاق المهمة (مثل كشف حركة المضرب في الصف الثامن من لعبة Breakout) دون الحاجة لأي تمرير استدلالي.
2. **استخراج المخططات الهندسية للمخرجات (Geometric Output Outline Extraction - Exp 2):**  
   استخراج خطوط القرار ثنائية الأبعاد وهندسة الحواف مباشرة من أوزان الوحدات المخفية في طبقة المخرجات.
3. **التركيب الافتراضي عبر الطبقات والرتبة الطيفية الفعالة (Cross-Layer Virtual Composition & Spectral Rank - Exp 3):**  
   يقوم `CrossLayerCircuitAnalyzer.analyze_cross_layer_induction` بضرب مصفوفات الأوزان عبر الطبقات ($W_{QK}^{(l_2)} W_{OV}^{(l_1)}$) لكشف رؤوس الاستقراء والنسخ (Induction Heads) دون مدخلات نصية، بينما يحسب `compute_effective_rank` إنتروبيا روي-فيترلي الطيفية لاستنتاج تعقيد البناء النحوي والمعجمي.
4. **تطعيم الدارات الفرعية المشروطة (Conditional Sub-Circuit Grafting - Exp 4):**  
   يقوم `CircuitGrafter.graft_conditional_subcircuit` بحقن مسارات تجاوز مشروطة بالحد الأدنى ($\le 3.5\%$ من الأوزان) داخل الوحدات الخاملة في المصفوفة المضيفة، مما يخلق دارات التفافية ذاتية الإنهاء.
5. **التوليد الصفري للأوزان من القواعد الرمزية (Zero-Shot Weight Synthesis - Exp 5 & 6):**  
   يقوم `WeightSpaceCompiler.compile_breakout_policy_network` بترجمة قواعد اللعبة الخوارزمية مباشرة إلى موترات أوزان شبكة عصبية من طبقتين من الصفر دون أي تدريب أو خوارزمية انحدار متدرج (Backpropagation).
6. **التحسين المحدود بالميزانية لخطوات التمرير الأمامي (Budgeted Forward-Pass Rollout Optimization - Exp 6 & 8):**  
   يوفر `ForwardPassHarness.run_budgeted_optimization` حلقة استكشاف مقيدة (مثلاً 10 إلى 50 تمريرة أمامية فقط) مع بوابة تراجع تلقائي مشروطة بالتحسين (Keep-on-Improvement rollback gate).
7. **فحص توجيه الانتباه التبايني (Contrastive Attention-Routing Probing - Exp 7):**  
   يعزل `AttentionPatternAuditor.audit_sycophancy_attention` رموز الأسئلة الواقعية مقابل رموز اقتراحات المستخدم لتشخيص انحيازات التوجيه الدقيقة عندما تكون الفروق الساكنة في الأوزان موزعة وغير حاسمة.
8. **استئصال اتجاهات الأعمدة الانتقائية (Selective Column Direction Subtraction - Exp 8):**  
   يقوم `WeightPatcher.column_direction_subtract` بطرح اتجاهات الجواذب المرضية المسؤولة عن الحلقات المفرغة جراحياً وحصرياً من أكبر $K$ عمود إخراج (مثل 64 عموداً من 4096، أي $1.56\%$ من إجمالي الأوزان)، مما يعالج حلقات التفكير اللانهائية مع حماية $98.4\%$ من معاملات النموذج.
9. **تشخيص قابلية الجراحة مسبقاً (Pre-Surgery Amenability Diagnostic - ص 17):**  
   يميز `AmenabilityDiagnostic.evaluate_surgical_amenability` بين عقبات الجواذب القابلة للاستئصال (معدل تكرار $\ge 30\%$ مع هيمنة طيفية $\sigma_0/\sigma_1$) وبين العجز المعرفي الأساسي، مطلقاً تحذيراً نوسيسبتيفياً (الألم المجازي) عندما تكون الجراحة غير مجدية.
10. **تدقيق الأبواب الخلفية والتطروادات بدون تشغيل (Zero-Evaluation Trojan Auditing - ص 19):**  
    يكتشف `WeightSecurityAuditor` المحفزات الخبيثة الكامنة مباشرة من هندسة فضاء الأوزان (عصبونات شاذة بـ z-score تتجاوز $4.5\sigma$) دون الحاجة لحالات اختبارية، وهو أمر حاسم لتدقيق محركات الذكاء الاصطناعي المدمجة داخل برمجيات ويندوز.
11. **زرع الفضاءات الفرعية عبر المعماريات المختلفة (Cross-Architecture Subspace Transplantation - ص 19):**  
    يقوم `CircuitGrafter.transplant_reasoning_subspace` بإسقاط أنماط الدارات الفكرية الرئيسية عبر أبعاد موترات غير متطابقة من خلال الاستيفاء الرياضي المستمر.

---

## 8. خارطة طريق التطوير المستقبلية وسجل الأثر التاريخي (Historical Lineage Archive)

إن الحفاظ على هذه الترسانة المتقدمة يخدم ثلاثة أهداف هندسية وتوثيقية محورية:

* **1. الجبهة الفاعلة للتطوير المستمر (Active Development Frontier):**  
  تشكل هذه الآليات قائمة المهام الهندسية الملموسة للمراحل القادمة في `Bintra`، بما في ذلك: الرفع الآلي لشفرة Ghidra P-code من التحليل الرمزي إلى الفضاء العصبي، وفك تعمية تدفق التحكم المسطح (CFF) بالكامل مع إعادة بناء صيغة SSA، واعتراض ذاكرة محركات DirectML و WinML التنفيذية في وقت التشغيل.
* **2. منصة مفتوحة للباحثين والمطورين المساهمين (Open Platform for Future Collaborators):**  
  من خلال التوثيق الصريح للأدوات التشغيلية الحالية والخوارزميات الكامنة، نتيح للمطورين والباحثين الخارجيين في مجتمع المصدر المفتوح الانطلاق الفوري لاختبار هذه القدرات، وقياس أدائها المعياري، والإضافة عليها دون الحاجة للبدء من نقطة الصفر.
* **3. سجل الأثر التاريخي والمصدرية التصميمية (Historical Lineage & Design Provenance):**  
  في حال قيام إصدارات معمارية مستقبلية كبرى بإلغاء أو إعادة هيكلة أو فصل بعض الوحدات التجريبية، فإن هذا التوثيق والشفرة البرمجية المرافقة يمثلان سجلاً تاريخياً أبدياً يوثق لحظة ولادة الجسر الهندسي بين برمجة فضاء الأوزان (Weight-Space Programming) والهندسة العكسية للبرمجيات التنفيذية الأصلية المجمعة.

---

## 9. مصفوفة القرارات المعمارية لتشخيص ويندوز والقياس عن بُعد (Windows Telemetry Architecture)

للاطلاع على تفاصيل خريطة الطريق المرحلية ومصفوفة تقييم الأدوات الكاملة، يُرجى مراجعة وثيقة **[ROADMAP.md](ROADMAP.md)**.

تم حسم المفاضلة بين تقنيات مراقبة وتشخيص نظام ويندوز وفق المبادئ الهندسية التالية:
1. **تتبع أحداث ويندوز (ETW - Event Tracing for Windows) [مُسَلَّم هجيناً في v1.0.0]:**
   تم بناء مستهلك ETW الهجين في [`etw_capture_engine.py`](../src/windows_intelligence/runtime_telemetry/etw_capture_engine.py) (`OpenTraceW`/`ProcessTrace` في الجلسات المرفوعة + مساري `CreateToolhelp32Snapshot` و `WEVTAPI` غير المرفوعين) وربطه بمحلل الانهيارات، مع التخطيط لتوسيع مفككات TDH المتخصصة مستقبلاً.
2. **سجل الأحداث (Windows Event Log API) [معتمد رسمياً عبر Win32]:**
   اعتماد مكتبة Windows الأصلية `wevtapi.dll` داخل العملية (`EvtQuery`, `EvtNext`, `EvtRender`, `EvtClose`) كمسار أساسي فائق السرعة، مع الإبقاء على `wevtutil` كمسار احتياطي فقط عند غياب الصلاحيات المباشرة.
3. **ترويسات النواة `phnt` (Native NTAPI):**
   دمج البنى غير الموثقة في ويندوز (مثل `TEB` و `PEB` ومصفوفات تخفيف الاستغلال) مباشرة لفحص الذاكرة العميقة دون تبعيات خارجية.
4. **استبعاد واجهة WMI / CIM من المسارات الحرجة:**
   نظراً لثقل WMI واعتمادها على خدمات COM، يتم الاعتماد حصراً على واجهات Win32 خفيفة الوزن (`SetupAPI`, `CfgMgr32`, `PSAPI`, `Restart Manager`).
5. **استقلالية النظام وعدم فرض تبعيات Sysinternals:**
   الاستغناء عن الأدوات الخارجية بالاعتماد التام على دوال Windows الأصلية (مثل `RstrtMgr.dll` لكشف أقفال الملفات بديلاً لـ `handle.exe`).

## Code Organization (Productionization Pass)

The CLI and MCP front-ends were rebuilt as thin layers over per-domain handlers (measured with radon, verified with a behavioural contract snapshot of 142 CLI invocations and 27 MCP requests):

| Component | Before | After |
|---|---|---|
| `cli._dispatch_cli` | 1 function, cyclomatic complexity 422, ~2,600 lines | 20-line dispatcher over `bintra_cli.registry` (lazy `name -> module:handler` table) |
| `BintraMcpServer.dispatch_tool` | complexity 253, ~1,070 lines | 7-line lookup in `bintra_mcp.tools.TOOL_HANDLERS`; handlers are methods of 7 domain mixins |
| `TOOLS_REGISTRY` | 1,237-line literal inside `mcp_server.py` | `bintra_mcp/tool_schemas.py` |
| Engine sub-CLIs | argparse `main()` inside `binary_neural_engine` / `bintra_engine`, reached by rewriting `sys.argv` | `bintra_cli.commands.binary/weights`; handlers normalise a local argv copy; engines keep a compat shim |
| Write-path policy | copied per command | `bintra_cli.commands._common.guard_output_path()` |

Handler modules are imported only when one of their commands runs, so start-up cost does not grow with the command surface (`bintra --version`: 0.41 s -> 0.10 s).

## Read-Only Reverse Engineering & Hardware Subsystem Upgrades
- **PE/COFF Directory Coverage (`src/binary_neural_engine.py`):** `BinaryFormatInspector.inspect()` extracts Rich Header, TLS callbacks, Load Config, Authenticode certificates, and CLR/.NET metadata alongside chunked C-string reads and vectorized checksums.
- **P-Code & Live Bridge (`src/ghidra_pcode_vectorizer.py`, `src/ghidra_live_bridge.py`):** `PcodeVectorizer.vectorize_high_function()` folds `ControlFlowGraphAnalyzer` cyclomatic complexity and back-edge density into 64-D embeddings; `GhidraLiveBridgeServer` exposes `ghidra.query_cached_functions` with lock-protected LRU state and `deque` command buffering.
- **Hardware & Offline Driver Correlation (`src/windows_intelligence/device_intelligence/`, `system_introspection/device_inspector.py`):** `NativeDeviceInspector` decodes `CM_PROB_*` codes and frees `HDEVINFO` handles via `SetupDiDestroyDeviceInfoList`; `DriverPackageInventory.parse_inf_text()` and `DriverMatcher.match_offline_device_to_infs()` enable cross-platform `.inf` Driver Rank matching.

## 10. Policy-Governed DAG Orchestration & Modular Security Kernel (`v1.2.0`)
- **Orchestration Engine (`src/orchestration/`):**
  - `TaskOrchestrator` (`task_runner.py`) coordinates bounded topological DAG execution with `ExecutionGuard` `TargetScope` propagation across worker threads, strict deadline enforcement (including late-completing futures), per-attempt cooperative cancellation (`threading.Event`), bounded retired-executor tracking (`DEFAULT_MAX_ORPHAN_MULTIPLIER`), and fallback activation.
  - `ExecutionStateStore` (`execution_store.py`) persists execution plans, step checkpoints, idempotency replay keys, and attempt leases/fencing tokens using SQLite WAL (`PRAGMA busy_timeout=5000` prior to `journal_mode=WAL`).
  - `RuntimeCapabilityProbe`, `ResourceAdmissionGate`, `CircuitBreaker`, `ExecutionEventStream`, and `ExecutionEvidenceReceipt` provide live readiness discovery, bounded concurrency admission, failure isolation, and structured evidence receipts.
- **Modular Security Kernel & HMAC Anchoring (`src/security/`):**
  - Split cleanly into dedicated modules: `config.py`, `path_identity.py`, `target_scope.py`, `capability_registry.py`, `policy_engine.py`, `execution_guard.py`, `ghidra_guard.py`, `_audit_lock.py`, `_audit_storage.py`, `audit_logger.py`, `_win32.py`, and `subprocess_broker.py`.
  - `PolicyEngine.policy_fingerprint()` hashes canonicalized workspace/target scope, capability matrix grants (`CapabilityRegistry.COMPONENT_CAPABILITIES`), MCP tool security classification (`TOOL_SECURITY_METADATA` / `SIDE_EFFECT_CAPABLE_TOOLS`), HMAC flags, segment limit (`2` MiB default), and prohibited hazards.
  - Optional `BINTRA_AUDIT_HMAC_KEY` signs audit entries (`record_hmac`) and refuses downgrade fail-closed when signed records appear without the key across disk segments, sealed caches, tail sync, and in-memory journals; `BINTRA_PROVENANCE_HMAC_KEY` signs and verifies Ghidra `.provenance.json` manifests symmetrically across Python/Java exporters and `BinaryTriageOrchestrator.verify_ghidra_export_provenance`.
