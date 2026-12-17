import { Routes } from '@angular/router';
import { KevTable } from './kev-table/kev-table';

export const routes: Routes = [
  { path: '', component: KevTable, title: 'Known exploited vulnerabilities | VulnExplore' },
  {
    path: 'cve/:id',
    loadComponent: () => import('./cve-detail/cve-detail').then((m) => m.CveDetail),
  },
  {
    path: 'my-stack',
    loadComponent: () => import('./my-stack/my-stack').then((m) => m.MyStack),
    title: 'My stack | VulnExplore',
  },
  {
    path: 'trends',
    loadComponent: () => import('./trends/trends').then((m) => m.Trends),
    title: 'Trends | VulnExplore',
  },
  {
    path: 'about',
    loadComponent: () => import('./about/about').then((m) => m.About),
    title: 'About and methodology | VulnExplore',
  },
  { path: '**', redirectTo: '' },
];
