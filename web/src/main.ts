import { ClarityIcons, angleIcon } from '@clr/angular';
import { bootstrapApplication } from '@angular/platform-browser';
import { appConfig } from './app/app.config';
import { App } from './app/app';
import { initPreferences } from './app/preferences';
import { initTheme } from './app/theme';

// Icons used by Clarity components that are not registered automatically (datagrid expand caret).
ClarityIcons.addIcons(angleIcon);

// Apply the saved theme before the first render so dark-mode users do not see a light flash.
initTheme();
initPreferences();

bootstrapApplication(App, appConfig)
  .catch((err) => console.error(err));
