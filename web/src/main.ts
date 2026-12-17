import { ClarityIcons, angleIcon } from '@clr/angular';
import { bootstrapApplication } from '@angular/platform-browser';
import { appConfig } from './app/app.config';
import { App } from './app/app';

// Icons used by Clarity components that are not registered automatically (datagrid expand caret).
ClarityIcons.addIcons(angleIcon);

bootstrapApplication(App, appConfig)
  .catch((err) => console.error(err));
