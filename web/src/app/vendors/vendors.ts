import { Component, OnInit, computed, inject } from '@angular/core';
import { ClrDatagridModule, ClrDatagridSortOrder } from '@clr/angular';
import { RouterLink } from '@angular/router';
import { DataService } from '../data/data.service';
import { TPipe } from '../i18n/t.pipe';
import { slug } from '../shared/slug';
import { vendorTable } from '../shared/stats';
import { Skeleton } from '../skeleton/skeleton';

@Component({
  selector: 'app-vendors',
  imports: [Skeleton, ClrDatagridModule, RouterLink, TPipe],
  templateUrl: './vendors.html',
  styleUrl: '../vendor/vendor.scss',
})
export class Vendors implements OnInit {
  protected readonly data = inject(DataService);
  protected readonly SortDesc = ClrDatagridSortOrder.DESC;
  protected readonly rows = computed(() => vendorTable(this.data.rows(), slug));

  ngOnInit(): void {
    void this.data.load();
  }
}
