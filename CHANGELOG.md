# Changelog

- «История сайта»: семья событий может кончаться подчёркиванием (`setting_`), не только точкой. Так larena/setting объявляет свои события `setting_changed`, `setting_reset`, `setting_scheduled`… и смена шаблона и других настроек сайта видна в истории (координатор, пункт B, 12.12). Объявление без разделителя в конце (`every`) по-прежнему не принимается; `settings_imported` в семью `setting_` не входит. Тест: `AuditHistoryAdminTest::testDeclaredEventFamiliesAppearWithTheirOwnLabel`. Описание `historySources()` собрано в один блок перед методом.
